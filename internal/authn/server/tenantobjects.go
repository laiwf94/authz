package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Limits of the tenant configuration admin API.
const (
	// MaxConfigObjectBody bounds the body of a PUT of one provider or
	// app: an app holds its access rules, which can be many.
	MaxConfigObjectBody = 1 << 20
	// maxObjectIDLen bounds the {id} of a path; the configuration's own
	// rules decide which IDs are valid.
	maxObjectIDLen = 128
	// maxProblemsReported is how many problems a refused write lists.
	maxProblemsReported = 100
)

// objectKind is one kind of tenant configuration object the admin API
// serves: a provider or an app.
type objectKind struct {
	name, plural string
	// list returns the tenant's objects of this kind.
	list func(tenantconfig.Objects) any
	// decode reads one object from body and returns its ID; the object
	// with that ID is then stored by put.
	decode func(body []byte) (id string, obj any, err error)
	put    func(st *tenantconfig.Store, base *config.Config, tenantID string, obj any) (storage.Revision, error)
	del    func(st *tenantconfig.Store, base *config.Config, tenantID, id string) (storage.Revision, error)
}

var objectKinds = []objectKind{
	{name: "provider", plural: "providers",
		list: func(o tenantconfig.Objects) any { return nonNil(o.Providers) },
		decode: func(body []byte) (string, any, error) {
			var p config.Provider
			err := decodeStrict(body, &p)
			return p.ID, &p, err
		},
		put: func(st *tenantconfig.Store, base *config.Config, id string, obj any) (storage.Revision, error) {
			return st.PutProvider(base, id, *obj.(*config.Provider))
		},
		del: (*tenantconfig.Store).DeleteProvider},
	{name: "app", plural: "apps",
		list: func(o tenantconfig.Objects) any { return nonNil(o.Apps) },
		decode: func(body []byte) (string, any, error) {
			var a config.App
			err := decodeStrict(body, &a)
			return a.ID, &a, err
		},
		put: func(st *tenantconfig.Store, base *config.Config, id string, obj any) (storage.Revision, error) {
			return st.PutApp(base, id, *obj.(*config.App))
		},
		del: (*tenantconfig.Store).DeleteApp},
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// setID gives a decoded object the ID of its path when its body names
// none.
func setID(obj any, id string) {
	switch o := obj.(type) {
	case *config.Provider:
		o.ID = id
	case *config.App:
		o.ID = id
	}
}

// tenantObjectRoutes registers the tenant configuration admin API:
//
//	GET    /admin/tenants/{tenant}/config          all the tenant's own objects
//	PUT    /admin/tenants/{tenant}/config          replace them all (body: {"providers", "apps"})
//	GET    /admin/tenants/{tenant}/providers       the tenant's own providers
//	PUT    /admin/tenants/{tenant}/providers/{id}  store one (body: a provider)
//	DELETE /admin/tenants/{tenant}/providers/{id}  remove one
//
// and the same under /apps for apps.
func (s *Server) tenantObjectRoutes() {
	s.route(s.adminMux, "GET /admin/tenants/{tenant}/config", s.adminOnly(s.handleGetConfig))
	s.route(s.adminMux, "PUT /admin/tenants/{tenant}/config", s.adminOnly(s.handlePutConfig))
	for _, k := range objectKinds {
		base := "/admin/tenants/{tenant}/" + k.plural
		s.route(s.adminMux, "GET "+base, s.adminOnly(func(w http.ResponseWriter, r *http.Request) { s.handleListObjects(w, r, k) }))
		s.route(s.adminMux, "PUT "+base+"/{id}", s.adminOnly(func(w http.ResponseWriter, r *http.Request) { s.handlePutObject(w, r, k) }))
		s.route(s.adminMux, "DELETE "+base+"/{id}", s.adminOnly(func(w http.ResponseWriter, r *http.Request) { s.handleDeleteObject(w, r, k) }))
	}
}

// objectStore returns the store of tenants' objects and the tenant the
// path names, or writes why the call cannot be served.
func (s *Server) objectStore(w http.ResponseWriter, r *http.Request) (*tenantconfig.Store, string, bool) {
	var st *tenantconfig.Store
	if t := s.opts.Tenancy; t != nil {
		st = t.Objects
	}
	if st == nil {
		writeError(w, r, http.StatusNotFound, "not_found", "this gateway keeps no tenant configuration objects; they need tenancy")
		return nil, "", false
	}
	id := r.PathValue("tenant")
	if len(id) > tenant.MaxIDLen || tenant.In(id).Validate() != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "tenant must be a tenant ID in lowercase letters, digits and inner hyphens")
		return nil, "", false
	}
	return st, id, true
}

// objectID returns the {id} of the path, or writes why it is refused.
func objectID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxObjectIDLen {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "id must be 1-128 bytes")
		return "", false
	}
	return id, true
}

// handleListObjects: GET /admin/tenants/{tenant}/providers or /apps.
func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request, k objectKind) {
	st, tid, ok := s.objectStore(w, r)
	if !ok {
		return
	}
	o, err := st.Objects(tid)
	if err != nil {
		s.adminRefuse(w, r, tenant.In(tid), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": tid, k.plural: k.list(o)})
}

// handlePutObject: PUT /admin/tenants/{tenant}/{providers,apps}/{id}.
// The body is the object, as the file writes it; its "id", when given,
// must be the path's.
func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, k objectKind) {
	st, tid, ok := s.objectStore(w, r)
	if !ok {
		return
	}
	id, ok := objectID(w, r)
	if !ok {
		return
	}
	body, ok := readObjectBody(w, r)
	if !ok {
		return
	}
	bodyID, obj, err := k.decode(body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	switch bodyID {
	case "":
		setID(obj, id)
	case id:
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "the body's id is not the path's")
		return
	}
	rev, err := k.put(st, s.rt.Load().cfg, tid, obj)
	s.objectWritten(w, r, k.name, id, tid, "put", rev, err, map[string]any{k.name: obj})
}

// handleDeleteObject: DELETE /admin/tenants/{tenant}/{providers,apps}/{id}.
func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, k objectKind) {
	st, tid, ok := s.objectStore(w, r)
	if !ok {
		return
	}
	id, ok := objectID(w, r)
	if !ok {
		return
	}
	rev, err := k.del(st, s.rt.Load().cfg, tid, id)
	s.objectWritten(w, r, k.name, id, tid, "delete", rev, err, nil)
}

// objectWritten answers and audits a write to tenant tid's objects: a
// put or delete of one object (kind provider or app, with its id) or a
// replace of the whole set (kind config, no id). On success the answer
// is out with the tenant and the revision added.
func (s *Server) objectWritten(w http.ResponseWriter, r *http.Request, kind, id, tid, op string,
	rev storage.Revision, err error, out map[string]any) {
	subject := kind
	if id != "" {
		subject += ":" + id
	}
	env := audit.Envelope{Tenant: tid, Actor: "admin", Subject: subject, Action: "tenant_config." + op}
	attrs := []slog.Attr{slog.String("kind", kind), slog.String("id", id), slog.String("op", op)}
	switch {
	case err == nil:
		s.audit(r.Context(), env, audit.TenantConfigWritten{Kind: kind, ID: id, Revision: uint64(rev)},
			append(attrs, slog.Uint64("revision", uint64(rev)))...)
		if out == nil {
			out = map[string]any{}
		}
		out["tenant"], out["revision"] = tid, uint64(rev)
		writeJSON(w, http.StatusOK, out)
	case errors.Is(err, tenantconfig.ErrNotFound):
		env.Decision = audit.Deny
		s.audit(r.Context(), env, audit.TenantConfigRejected{Kind: kind, ID: id, Reason: "not_found"},
			append(attrs, slog.String("reason", "not_found"))...)
		writeError(w, r, http.StatusNotFound, "not_found", "the tenant has no "+kind+" "+quote(id)+" of its own")
	case errors.Is(err, tenantconfig.ErrInvalid):
		var problems config.Problems
		errors.As(err, &problems)
		msg := err.Error()
		if len(problems) > 0 {
			msg = problems.Error()
		}
		env.Decision = audit.Deny
		s.audit(r.Context(), env, audit.TenantConfigRejected{Kind: kind, ID: id, Reason: "invalid_config",
			Error: audit.Clean(msg, 4096)}, append(attrs, slog.String("reason", "invalid_config"), slog.String("error", msg))...)
		writeProblems(w, r, problems, msg)
	default:
		// Errors of the registry (a missing or disabled tenant) and of the
		// store are refused as an admin call in the tenant is.
		s.adminRefuse(w, r, tenant.In(tid), err)
	}
}

// handleGetConfig: GET /admin/tenants/{tenant}/config, all of the
// tenant's own objects.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	st, tid, ok := s.objectStore(w, r)
	if !ok {
		return
	}
	o, err := st.Objects(tid)
	if err != nil {
		s.adminRefuse(w, r, tenant.In(tid), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": tid, "providers": nonNil(o.Providers), "apps": nonNil(o.Apps)})
}

// handlePutConfig: PUT /admin/tenants/{tenant}/config
// {"providers": [...], "apps": [...]} makes those the tenant's objects,
// all of them, in one checked commit (tenantconfig.Store.Replace).
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	st, tid, ok := s.objectStore(w, r)
	if !ok {
		return
	}
	body, ok := readObjectBody(w, r)
	if !ok {
		return
	}
	var o tenantconfig.Objects
	if err := decodeStrict(body, &o); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	rev, err := st.Replace(s.rt.Load().cfg, tid, o)
	s.objectWritten(w, r, "config", "", tid, "replace", rev, err,
		map[string]any{"providers": nonNil(o.Providers), "apps": nonNil(o.Apps)})
}

// readObjectBody reads a JSON body of at most MaxConfigObjectBody bytes,
// or writes why it is refused.
func readObjectBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Header.Get("Content-Type") != "application/json" {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "Content-Type must be application/json")
		return nil, false
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, MaxConfigObjectBody)); err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "invalid_argument", "request body is too large or unreadable")
		return nil, false
	}
	return buf.Bytes(), true
}

// writeProblems refuses a write whose objects do not compose with the
// file: 400 invalid_config with the problems, each at its path in the
// composed configuration ($.providers[i], $.apps[i]).
func writeProblems(w http.ResponseWriter, r *http.Request, ps config.Problems, msg string) {
	list := make([]map[string]string, 0, min(len(ps), maxProblemsReported))
	for _, p := range ps {
		if len(list) == maxProblemsReported {
			break
		}
		list = append(list, map[string]string{"path": p.Path, "severity": p.Severity.String(), "message": p.Message})
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_config",
		"message":  "the tenant's objects after this change would not compose with the configuration: " + msg,
		"problems": list, "request_id": requestIDFrom(r.Context())}})
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// decodeStrict decodes one JSON object of body into v, refusing unknown
// members (client_secret among them: secrets are named with
// client_secret_env or client_secret_file, never stored).
func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid JSON body: " + err.Error())
	}
	if dec.More() {
		return errors.New("request body must be a single JSON object")
	}
	return nil
}

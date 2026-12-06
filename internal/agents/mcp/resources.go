package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// Resource methods. Subscriptions and resource templates are not offered:
// a gateway reads only resources an upstream lists, so that a rule's URI
// matchers see every URI that can be read.
const (
	MethodResourcesList = "resources/list"
	MethodResourcesRead = "resources/read"
)

// CodeResourceNotFound is the error the specification gives for a
// resources/read of a URI the server does not have.
const CodeResourceNotFound = -32002

// MaxResourceURIBytes bounds a resource URI.
const MaxResourceURIBytes = 2048

// ResourceInfo is a resource listed by resources/list, limited to the
// fields toolgate passes on. As with tools, icons and _meta are dropped.
type ResourceInfo struct {
	URI         string          `json:"uri"`
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	MimeType    string          `json:"mimeType,omitempty"`
	Size        *int64          `json:"size,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// ResourceHandler is implemented by a Handler that also serves resources.
// A server whose handler does not implement it answers the resource
// methods with "method not found" and does not advertise the capability.
type ResourceHandler interface {
	// ListResources returns the resources this caller may see, in a stable
	// order.
	ListResources(ctx context.Context, c *Caller) ([]ResourceInfo, error)
	// ReadResource returns the resources/read result object for uri, with
	// its contents array. Errors are sent as CallTool's are.
	ReadResource(ctx context.Context, c *Caller, uri string) (map[string]any, error)
}

// ResourceNotFound is the error for a URI that is not served, or that the
// caller may not learn exists.
func ResourceNotFound(uri string) *Error {
	if len(uri) > 256 {
		uri = uri[:256]
	}
	return &Error{RPC: jsonrpc.NewError(CodeResourceNotFound, "Resource not found").WithData(map[string]any{"uri": uri})}
}

// resources returns the handler's ResourceHandler, or nil.
func (s *Server) resources() ResourceHandler {
	rh, _ := s.cfg.Handler.(ResourceHandler)
	return rh
}

// capabilities is what the server advertises; legacy sessions are told
// that the lists never change unless the server sends notifications
// (ServerConfig.ListChanged).
func (s *Server) capabilities(legacy bool) map[string]any {
	if legacy {
		lc := s.cfg.ListChanged
		c := map[string]any{"tools": map[string]any{"listChanged": lc}}
		if s.resources() != nil {
			c["resources"] = map[string]any{"subscribe": false, "listChanged": lc}
		}
		if s.prompts() != nil {
			c["prompts"] = map[string]any{"listChanged": lc}
		}
		return c
	}
	c := map[string]any{"tools": map[string]any{}}
	if s.resources() != nil {
		c["resources"] = map[string]any{}
	}
	if s.prompts() != nil {
		c["prompts"] = map[string]any{}
	}
	return c
}

func (s *Server) resourcesList(w http.ResponseWriter, r *http.Request, msg *jsonrpc.Message, c *Caller, params map[string]any) {
	rh := s.resources()
	if rh == nil {
		s.methodNotFound(w, msg, c)
		return
	}
	if cur, ok := params["cursor"]; ok && cur != "" {
		s.fail(w, r, msg.ID, &Error{RPC: jsonrpc.NewError(jsonrpc.CodeInvalidParams, "invalid cursor: the list is returned in one page"),
			Status: statusFor(c, http.StatusBadRequest)})
		return
	}
	list, err := rh.ListResources(r.Context(), c)
	if err != nil {
		s.fail(w, r, msg.ID, legacyStatus(c, err))
		return
	}
	if list == nil {
		list = []ResourceInfo{}
	}
	res := map[string]any{"resources": list}
	if !c.Legacy {
		res["ttlMs"] = s.cfg.ListTTL.Milliseconds()
		res["cacheScope"] = "private"
	}
	s.writeResult(w, msg.ID, res, !c.Legacy)
}

func (s *Server) resourcesRead(w http.ResponseWriter, r *http.Request, msg *jsonrpc.Message, c *Caller, params map[string]any) {
	rh := s.resources()
	if rh == nil {
		s.methodNotFound(w, msg, c)
		return
	}
	uri, ok := params["uri"].(string)
	if !ok || uri == "" || len(uri) > MaxResourceURIBytes {
		s.fail(w, r, msg.ID, &Error{RPC: jsonrpc.NewError(jsonrpc.CodeInvalidParams,
			"params.uri must be a resource URI of at most %d bytes", MaxResourceURIBytes), Status: statusFor(c, http.StatusBadRequest)})
		return
	}
	res, err := rh.ReadResource(r.Context(), c, uri)
	if err != nil {
		s.fail(w, r, msg.ID, legacyStatus(c, err))
		return
	}
	s.writeResult(w, msg.ID, res, !c.Legacy)
}

func (s *Server) methodNotFound(w http.ResponseWriter, msg *jsonrpc.Message, c *Caller) {
	s.writeError(w, statusFor(c, http.StatusNotFound), msg.ID, jsonrpc.NewError(jsonrpc.CodeMethodNotFound, "Method not found: %s", msg.Method))
}

// checkNameHeader checks that a modern request's Mcp-Name header carries
// want: params.name of tools/call and prompts/get, params.uri of
// resources/read.
func (s *Server) checkNameHeader(w http.ResponseWriter, r *http.Request, msg *jsonrpc.Message, want, field string) bool {
	hn := r.Header.Values(HeaderName)
	if len(hn) != 1 {
		s.writeError(w, http.StatusBadRequest, msg.ID, jsonrpc.NewError(CodeHeaderMismatch, "%s header is required once for %s", HeaderName, msg.Method))
		return false
	}
	if dec, err := DecodeHeaderValue(hn[0]); err != nil || dec != want {
		s.writeError(w, http.StatusBadRequest, msg.ID, jsonrpc.NewError(CodeHeaderMismatch,
			"Header mismatch: %s does not match %s", HeaderName, field))
		return false
	}
	return true
}

// ListResources returns every resource the upstream offers, following
// pagination. An upstream without resources (method not found) has none.
func (c *Client) ListResources(ctx context.Context) ([]ResourceInfo, error) {
	var all []ResourceInfo
	cursor := ""
	for page := 0; page < c.cfg.MaxPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, MethodResourcesList, params, "", nil)
		if err != nil {
			if IsMethodNotFound(err) && page == 0 {
				return nil, nil
			}
			return nil, err
		}
		var res struct {
			Resources  []ResourceInfo `json:"resources"`
			NextCursor string         `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("%w: resources/list result: %v", ErrProtocol, err)
		}
		all = append(all, res.Resources...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("%w: resources/list has more than %d pages", ErrProtocol, c.cfg.MaxPages)
}

// ReadResource reads a resource and returns its decoded result object.
// The contents are checked to be an array of objects, each with a uri and
// exactly one of a text or a blob string; anything else is ErrProtocol.
func (c *Client) ReadResource(ctx context.Context, uri string) (map[string]any, error) {
	raw, err := c.call(ctx, MethodResourcesRead, map[string]any{"uri": uri}, uri, nil)
	if err != nil {
		return nil, err
	}
	v, err := jsonrpc.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: resources/read result: %v", ErrProtocol, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: resources/read result is not an object", ErrProtocol)
	}
	if err := CheckContents(m["contents"]); err != nil {
		return nil, fmt.Errorf("%w: resources/read result: %v", ErrProtocol, err)
	}
	return m, nil
}

// CheckContents checks a resources/read contents array: objects with a
// non-empty uri string and exactly one of text or blob, a string; mimeType,
// when present, a string.
func CheckContents(v any) error {
	items, ok := v.([]any)
	if !ok {
		return errors.New("contents must be an array")
	}
	for i, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return fmt.Errorf("contents[%d] must be an object", i)
		}
		if u, ok := m["uri"].(string); !ok || u == "" {
			return fmt.Errorf("contents[%d].uri must be a non-empty string", i)
		}
		_, isText := m["text"].(string)
		_, isBlob := m["blob"].(string)
		_, hasText := m["text"]
		_, hasBlob := m["blob"]
		if isText == isBlob || hasText != isText || hasBlob != isBlob {
			return fmt.Errorf("contents[%d] must have exactly one of text or blob, as a string", i)
		}
		if mt, ok := m["mimeType"]; ok {
			if _, ok := mt.(string); !ok {
				return fmt.Errorf("contents[%d].mimeType must be a string", i)
			}
		}
	}
	return nil
}

// IsMethodNotFound reports whether err is the upstream's "method not
// found" JSON-RPC error.
func IsMethodNotFound(err error) bool {
	var re *RPCError
	return errors.As(err, &re) && re.Err.Code == jsonrpc.CodeMethodNotFound
}

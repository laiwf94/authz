package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// Prompt methods. A prompt's messages are text an agent's model reads as
// its own instructions, so the gateway pins prompt definitions as it pins
// tools and passes prompts/get only under policy.
const (
	MethodPromptsList = "prompts/list"
	MethodPromptsGet  = "prompts/get"
)

// Limits on a prompts/get request.
const (
	MaxPromptArguments     = 64
	MaxPromptArgumentBytes = 64 << 10 // one argument's value
)

// PromptArgument is one argument a prompt accepts.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt is a prompt listed by prompts/list, limited to the fields
// toolgate passes on. As with tools, icons and _meta are dropped.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// Canonical returns the definition in canonical JSON, as Tool.Canonical
// does: reformatting does not change its hash, any change of content does.
// Arguments keep their order, which a client may show.
func (p Prompt) Canonical() ([]byte, error) {
	if !ValidToolName(p.Name) {
		return nil, fmt.Errorf("prompt %.80q: the name must be 1 to 128 letters, digits, underscores, hyphens or dots", p.Name)
	}
	m := map[string]any{"name": p.Name}
	if p.Title != "" {
		m["title"] = p.Title
	}
	if p.Description != "" {
		m["description"] = p.Description
	}
	if len(p.Arguments) > MaxPromptArguments {
		return nil, fmt.Errorf("prompt %q: more than %d arguments", p.Name, MaxPromptArguments)
	}
	if p.Arguments != nil {
		seen := map[string]bool{}
		args := make([]any, len(p.Arguments))
		for i, a := range p.Arguments {
			if a.Name == "" || len(a.Name) > 128 || !utf8.ValidString(a.Name) {
				return nil, fmt.Errorf("prompt %q: argument %d needs a name of 1 to 128 bytes", p.Name, i)
			}
			if seen[a.Name] {
				return nil, fmt.Errorf("prompt %q: argument %q is listed twice", p.Name, a.Name)
			}
			seen[a.Name] = true
			am := map[string]any{"name": a.Name}
			if a.Title != "" {
				am["title"] = a.Title
			}
			if a.Description != "" {
				am["description"] = a.Description
			}
			if a.Required {
				am["required"] = true
			}
			args[i] = am
		}
		m["arguments"] = args
	}
	return jsonrpc.Canonical(m)
}

// PromptHandler is implemented by a Handler that also serves prompts. A
// server whose handler does not implement it answers the prompt methods
// with "method not found" and does not advertise the capability.
type PromptHandler interface {
	// ListPrompts returns the prompts this caller may get, in a stable
	// order.
	ListPrompts(ctx context.Context, c *Caller) ([]Prompt, error)
	// GetPrompt returns the prompts/get result object for name, with its
	// messages array. Errors are sent as CallTool's are.
	GetPrompt(ctx context.Context, c *Caller, name string, args map[string]string) (map[string]any, error)
}

// prompts returns the handler's PromptHandler, or nil.
func (s *Server) prompts() PromptHandler {
	ph, _ := s.cfg.Handler.(PromptHandler)
	return ph
}

func (s *Server) promptsList(w http.ResponseWriter, r *http.Request, msg *jsonrpc.Message, c *Caller, params map[string]any) {
	ph := s.prompts()
	if ph == nil {
		s.methodNotFound(w, msg, c)
		return
	}
	if cur, ok := params["cursor"]; ok && cur != "" {
		s.fail(w, r, msg.ID, &Error{RPC: jsonrpc.NewError(jsonrpc.CodeInvalidParams, "invalid cursor: the list is returned in one page"),
			Status: statusFor(c, http.StatusBadRequest)})
		return
	}
	list, err := ph.ListPrompts(r.Context(), c)
	if err != nil {
		s.fail(w, r, msg.ID, legacyStatus(c, err))
		return
	}
	if list == nil {
		list = []Prompt{}
	}
	res := map[string]any{"prompts": list}
	if !c.Legacy {
		res["ttlMs"] = s.cfg.ListTTL.Milliseconds()
		res["cacheScope"] = "private"
	}
	s.writeResult(w, msg.ID, res, !c.Legacy)
}

func (s *Server) promptsGet(w http.ResponseWriter, r *http.Request, msg *jsonrpc.Message, c *Caller, params map[string]any) {
	ph := s.prompts()
	if ph == nil {
		s.methodNotFound(w, msg, c)
		return
	}
	bad := func(format string, a ...any) {
		s.fail(w, r, msg.ID, &Error{RPC: jsonrpc.NewError(jsonrpc.CodeInvalidParams, format, a...), Status: statusFor(c, http.StatusBadRequest)})
	}
	name, ok := params["name"].(string)
	if !ok || !ValidToolName(name) {
		bad("params.name must be a prompt name")
		return
	}
	args, err := PromptArguments(params["arguments"])
	if err != nil {
		bad("%v", err)
		return
	}
	res, err := ph.GetPrompt(r.Context(), c, name, args)
	if err != nil {
		s.fail(w, r, msg.ID, legacyStatus(c, err))
		return
	}
	s.writeResult(w, msg.ID, res, !c.Legacy)
}

// PromptArguments checks a prompts/get params.arguments value: absent or
// null, or an object of at most MaxPromptArguments string values, each at
// most MaxPromptArgumentBytes.
func PromptArguments(v any) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("params.arguments must be an object of strings")
	}
	if len(m) > MaxPromptArguments {
		return nil, fmt.Errorf("params.arguments has more than %d entries", MaxPromptArguments)
	}
	out := make(map[string]string, len(m))
	for k, e := range m {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("params.arguments.%.64s must be a string", k)
		}
		if len(s) > MaxPromptArgumentBytes {
			return nil, fmt.Errorf("params.arguments.%.64s is longer than %d bytes", k, MaxPromptArgumentBytes)
		}
		out[k] = s
	}
	return out, nil
}

// ListPrompts returns every prompt the upstream offers, following
// pagination. An upstream without prompts (method not found) has none.
func (c *Client) ListPrompts(ctx context.Context) ([]Prompt, error) {
	var all []Prompt
	cursor := ""
	for page := 0; page < c.cfg.MaxPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, MethodPromptsList, params, "", nil)
		if err != nil {
			if IsMethodNotFound(err) && page == 0 {
				return nil, nil
			}
			return nil, err
		}
		var res struct {
			Prompts    []Prompt `json:"prompts"`
			NextCursor string   `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("%w: prompts/list result: %v", ErrProtocol, err)
		}
		all = append(all, res.Prompts...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("%w: prompts/list has more than %d pages", ErrProtocol, c.cfg.MaxPages)
}

// GetPrompt gets a prompt and returns its decoded result object. The
// messages are checked by CheckMessages; anything else is ErrProtocol.
func (c *Client) GetPrompt(ctx context.Context, name string, args map[string]string) (map[string]any, error) {
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	raw, err := c.call(ctx, MethodPromptsGet, params, name, nil)
	if err != nil {
		return nil, err
	}
	v, err := jsonrpc.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: prompts/get result: %v", ErrProtocol, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: prompts/get result is not an object", ErrProtocol)
	}
	if d, ok := m["description"]; ok {
		if _, ok := d.(string); !ok {
			return nil, fmt.Errorf("%w: prompts/get result: description must be a string", ErrProtocol)
		}
	}
	if err := CheckMessages(m["messages"]); err != nil {
		return nil, fmt.Errorf("%w: prompts/get result: %v", ErrProtocol, err)
	}
	return m, nil
}

// CheckMessages checks a prompts/get messages array: objects with a role of
// "user" or "assistant" and a content object whose type is a string.
func CheckMessages(v any) error {
	items, ok := v.([]any)
	if !ok {
		return errors.New("messages must be an array")
	}
	for i, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return fmt.Errorf("messages[%d] must be an object", i)
		}
		if r := m["role"]; r != "user" && r != "assistant" {
			return fmt.Errorf(`messages[%d].role must be "user" or "assistant"`, i)
		}
		c, ok := m["content"].(map[string]any)
		if !ok {
			return fmt.Errorf("messages[%d].content must be an object", i)
		}
		if t, ok := c["type"].(string); !ok || t == "" {
			return fmt.Errorf("messages[%d].content.type must be a non-empty string", i)
		}
		if c["type"] == "text" {
			if _, ok := c["text"].(string); !ok {
				return fmt.Errorf("messages[%d].content.text must be a string", i)
			}
		}
	}
	return nil
}

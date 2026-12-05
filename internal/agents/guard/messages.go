package guard

import "unicode/utf8"

// OmittedMessage is the text that replaces the content of a prompt message
// that does not fit in max_bytes.
const OmittedMessage = "[prompt message omitted by toolgate: output size limit]"

// ApplyMessages guards a decoded prompts/get result in place, as Apply
// guards a tools/call result: deny patterns first, over the result as the
// upstream sent it (a match refuses it whole and leaves it unchanged), then
// redaction of every string but base64 payloads, then max_bytes over the
// messages. max_bytes counts the bytes of each text content and the encoded
// size of any other content. Messages are kept in order: a text that does
// not fit is cut at a character boundary and marked, and other content that
// does not fit, like every message after the budget is spent, is replaced
// by a text content saying it was omitted, keeping the message's role.
func (g *Guard) ApplyMessages(result map[string]any) Report {
	var r Report
	r.BytesBefore = encodedSize(result)
	if g != nil {
		if len(g.deny) > 0 {
			if r.Refused = g.refused(result); r.Refused != "" {
				r.BytesAfter = r.BytesBefore
				return r
			}
		}
		for k, v := range result {
			result[k] = g.redact(k, v, &r)
		}
		if g.maxBytes > 0 && messagesSize(result) > g.maxBytes {
			g.truncateMessages(result, &r)
		}
	}
	r.BytesAfter = encodedSize(result)
	return r
}

// messageSize is the bytes max_bytes counts for one message's content.
func messageSize(content any) (n int, text string, isText bool) {
	c, _ := content.(map[string]any)
	if t, ok := c["text"].(string); ok && c["type"] == "text" {
		return len(t), t, true
	}
	return encodedSize(content), "", false
}

func messagesSize(result map[string]any) int {
	n := 0
	msgs, _ := result["messages"].([]any)
	for _, m := range msgs {
		mm, _ := m.(map[string]any)
		s, _, _ := messageSize(mm["content"])
		n += s
	}
	return n
}

func (g *Guard) truncateMessages(result map[string]any, r *Report) {
	r.Truncated = true
	msgs, _ := result["messages"].([]any)
	budget := g.maxBytes
	for _, m := range msgs {
		mm, _ := m.(map[string]any)
		if mm == nil {
			continue
		}
		size, text, isText := messageSize(mm["content"])
		if size <= budget {
			budget -= size
			continue
		}
		if isText && budget > 0 {
			cut := text[:budget]
			for !utf8.ValidString(cut) {
				cut = cut[:len(cut)-1]
			}
			mm["content"] = map[string]any{"type": "text", "text": cut + truncatedMarker}
			budget = 0
			continue
		}
		mm["content"] = map[string]any{"type": "text", "text": OmittedMessage}
		budget = 0
	}
}

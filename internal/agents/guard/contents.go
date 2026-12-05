package guard

import "unicode/utf8"

// OmittedContents is the text that replaces a resource content item that
// does not fit in max_bytes.
const OmittedContents = "[resource contents omitted by toolgate: output size limit]"

// ApplyContents guards a decoded resources/read result in place, as Apply
// guards a tools/call result: deny patterns first, over the result as the
// upstream sent it (a match refuses it whole and leaves it unchanged), then
// redaction of every string but the base64 blobs, then max_bytes over the
// contents array. max_bytes counts the bytes of each text and of each blob
// as sent. A text that does not fit is cut at a character boundary and
// marked; a blob cannot be cut and stay valid, so one that does not fit is
// replaced, as is every item after the budget is spent, by a text item
// with the same uri saying it was omitted.
func (g *Guard) ApplyContents(result map[string]any) Report {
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
		if g.maxBytes > 0 && contentsSize(result) > g.maxBytes {
			g.truncateContents(result, &r)
		}
	}
	r.BytesAfter = encodedSize(result)
	return r
}

func contentsSize(result map[string]any) int {
	n := 0
	items, _ := result["contents"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		if s, ok := m["text"].(string); ok {
			n += len(s)
		} else if s, ok := m["blob"].(string); ok {
			n += len(s)
		}
	}
	return n
}

func (g *Guard) truncateContents(result map[string]any, r *Report) {
	r.Truncated = true
	items, _ := result["contents"].([]any)
	budget := g.maxBytes
	for i, it := range items {
		m, _ := it.(map[string]any)
		if text, ok := m["text"].(string); ok && budget > 0 {
			if len(text) <= budget {
				budget -= len(text)
				continue
			}
			cut := text[:budget]
			for !utf8.ValidString(cut) {
				cut = cut[:len(cut)-1]
			}
			m["text"] = cut + truncatedMarker
			budget = 0
			continue
		}
		if blob, ok := m["blob"].(string); ok && len(blob) <= budget {
			budget -= len(blob)
			continue
		}
		if text, ok := m["text"].(string); ok && text == "" {
			continue
		}
		items[i] = omitted(m)
		budget = 0
	}
}

func omitted(m map[string]any) map[string]any {
	return map[string]any{"uri": m["uri"], "mimeType": "text/plain", "text": OmittedContents}
}

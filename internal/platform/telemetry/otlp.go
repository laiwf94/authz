package telemetry

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// The OTLP/JSON encoding, written by hand: trace and span IDs are hex
// strings, 64-bit integers are decimal strings, enums are numbers, and a
// double that JSON cannot hold is "NaN", "Infinity" or "-Infinity", as the
// protobuf JSON mapping has them.

// ScopeName is the instrumentation scope every span and metric is sent
// under.
const ScopeName = "github.com/laiwf94/authz"

// encodeScope encodes the resource every request of one exporter carries,
// "resource":{"attributes":[...]}, with service.name "authz" unless the
// resource names the service.
func encodeScope(resource []trace.Attr) []byte {
	hasName := false
	for _, a := range resource {
		hasName = hasName || a.Key == "service.name"
	}
	if !hasName {
		resource = append([]trace.Attr{trace.String("service.name", "authz")}, resource...)
	}
	b := []byte(`"resource":{"attributes":`)
	b = appendAttrs(b, resource)
	return append(b, '}')
}

// encodeSpans encodes one ExportTraceServiceRequest.
func encodeSpans(scope []byte, spans []trace.SpanData) []byte {
	b := make([]byte, 0, 256+len(scope)+len(spans)*400)
	b = append(b, `{"resourceSpans":[{`...)
	b = append(b, scope...)
	b = append(b, `,"scopeSpans":[{"scope":{"name":"`+ScopeName+`"},"spans":[`...)
	for i := range spans {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendSpan(b, &spans[i])
	}
	return append(b, `]}]}]}`...)
}

func appendSpan(b []byte, s *trace.SpanData) []byte {
	b = append(b, `{"traceId":"`...)
	b = hex.AppendEncode(b, s.TraceID[:])
	b = append(b, `","spanId":"`...)
	b = hex.AppendEncode(b, s.SpanID[:])
	b = append(b, '"')
	if s.Parent.IsValid() {
		b = append(b, `,"parentSpanId":"`...)
		b = hex.AppendEncode(b, s.Parent[:])
		b = append(b, '"')
	}
	if s.State != "" {
		b = append(b, `,"traceState":`...)
		b = appendString(b, s.State)
	}
	b = append(b, `,"flags":`...)
	b = strconv.AppendUint(b, uint64(s.Flags), 10)
	b = append(b, `,"name":`...)
	b = appendString(b, s.Name)
	b = append(b, `,"kind":`...)
	b = strconv.AppendUint(b, uint64(s.Kind), 10)
	b = append(b, `,"startTimeUnixNano":`...)
	b = appendNanos(b, s.Start)
	b = append(b, `,"endTimeUnixNano":`...)
	b = appendNanos(b, s.End)
	if len(s.Attrs) > 0 {
		b = append(b, `,"attributes":`...)
		b = appendAttrs(b, s.Attrs)
	}
	if s.DroppedAttrs > 0 {
		b = append(b, `,"droppedAttributesCount":`...)
		b = strconv.AppendInt(b, int64(s.DroppedAttrs), 10)
	}
	if s.Status != trace.StatusUnset {
		b = append(b, `,"status":{"code":`...)
		b = strconv.AppendUint(b, uint64(s.Status), 10)
		if s.StatusMessage != "" {
			b = append(b, `,"message":`...)
			b = appendString(b, s.StatusMessage)
		}
		b = append(b, '}')
	}
	return append(b, '}')
}

// encodeMetrics encodes one ExportMetricsServiceRequest: counters as
// monotonic cumulative sums, gauges as gauges and histograms as cumulative
// explicit-bucket histograms, all with start the exporter's start time.
func encodeMetrics(scope []byte, fams []metrics.Family, start, now time.Time) []byte {
	b := make([]byte, 0, 1024)
	b = append(b, `{"resourceMetrics":[{`...)
	b = append(b, scope...)
	b = append(b, `,"scopeMetrics":[{"scope":{"name":"`+ScopeName+`"},"metrics":[`...)
	for i, f := range fams {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, `{"name":`...)
		b = appendString(b, f.Name)
		if f.Help != "" {
			b = append(b, `,"description":`...)
			b = appendString(b, f.Help)
		}
		if f.Type == metrics.TypeHistogram || strings.HasSuffix(f.Name, "_seconds") {
			b = append(b, `,"unit":"s"`...)
		}
		switch f.Type {
		case metrics.TypeCounter:
			b = append(b, `,"sum":{"aggregationTemporality":2,"isMonotonic":true,"dataPoints":[`...)
		case metrics.TypeGauge:
			b = append(b, `,"gauge":{"dataPoints":[`...)
		default:
			b = append(b, `,"histogram":{"aggregationTemporality":2,"dataPoints":[`...)
		}
		for j := range f.Series {
			s := &f.Series[j]
			if j > 0 {
				b = append(b, ',')
			}
			b = append(b, '{')
			if len(s.Labels) > 0 {
				b = append(b, `"attributes":[`...)
				for k, l := range s.Labels {
					if k > 0 {
						b = append(b, ',')
					}
					b = append(b, `{"key":`...)
					b = appendString(b, l.Name)
					b = append(b, `,"value":{"stringValue":`...)
					b = appendString(b, l.Value)
					b = append(b, `}}`...)
				}
				b = append(b, `],`...)
			}
			if f.Type != metrics.TypeGauge {
				b = append(b, `"startTimeUnixNano":`...)
				b = appendNanos(b, start)
				b = append(b, ',')
			}
			b = append(b, `"timeUnixNano":`...)
			b = appendNanos(b, now)
			switch f.Type {
			case metrics.TypeCounter:
				b = append(b, `,"asInt":"`...)
				b = strconv.AppendUint(b, s.Count, 10)
				b = append(b, '"')
			case metrics.TypeGauge:
				b = append(b, `,"asDouble":`...)
				b = appendDouble(b, s.Value)
			default:
				// count must equal the buckets' sum; a snapshot read
				// during an Observe can have them differ by one.
				var count uint64
				for _, c := range s.Buckets {
					count += c
				}
				b = append(b, `,"count":"`...)
				b = strconv.AppendUint(b, count, 10)
				b = append(b, `","sum":`...)
				b = appendDouble(b, s.Value)
				b = append(b, `,"bucketCounts":[`...)
				for k, c := range s.Buckets {
					if k > 0 {
						b = append(b, ',')
					}
					b = append(b, '"')
					b = strconv.AppendUint(b, c, 10)
					b = append(b, '"')
				}
				b = append(b, `],"explicitBounds":[`...)
				for k, bound := range f.Bounds {
					if k > 0 {
						b = append(b, ',')
					}
					b = appendDouble(b, bound)
				}
				b = append(b, ']')
			}
			b = append(b, '}')
		}
		b = append(b, `]}}`...)
	}
	return append(b, `]}]}]}`...)
}

// splitPoints cuts a snapshot into parts of at most n data points, splitting
// a family between parts where it has to.
func splitPoints(fams []metrics.Family, n int) [][]metrics.Family {
	var out [][]metrics.Family
	var cur []metrics.Family
	room := n
	for _, f := range fams {
		for len(f.Series) > 0 {
			take := min(room, len(f.Series))
			part := f
			part.Series = f.Series[:take]
			cur = append(cur, part)
			f.Series = f.Series[take:]
			if room -= take; room == 0 {
				out, cur, room = append(out, cur), nil, n
			}
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func countPoints(fams []metrics.Family) int {
	n := 0
	for _, f := range fams {
		n += len(f.Series)
	}
	return n
}

func appendAttrs(b []byte, attrs []trace.Attr) []byte {
	b = append(b, '[')
	for i, a := range attrs {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, `{"key":`...)
		b = appendString(b, a.Key)
		switch a.Type {
		case trace.TypeInt:
			b = append(b, `,"value":{"intValue":"`...)
			b = strconv.AppendInt(b, a.Int, 10)
			b = append(b, `"}}`...)
		case trace.TypeBool:
			b = append(b, `,"value":{"boolValue":`...)
			b = strconv.AppendBool(b, a.Int != 0)
			b = append(b, `}}`...)
		default:
			b = append(b, `,"value":{"stringValue":`...)
			b = appendString(b, a.Str)
			b = append(b, `}}`...)
		}
	}
	return append(b, ']')
}

// appendNanos appends t as a quoted count of nanoseconds since the Unix
// epoch; the zero time is "0".
func appendNanos(b []byte, t time.Time) []byte {
	var n int64
	if !t.IsZero() {
		n = t.UnixNano()
	}
	b = append(b, '"')
	b = strconv.AppendInt(b, n, 10)
	return append(b, '"')
}

func appendDouble(b []byte, f float64) []byte {
	switch {
	case math.IsNaN(f):
		return append(b, `"NaN"`...)
	case math.IsInf(f, 1):
		return append(b, `"Infinity"`...)
	case math.IsInf(f, -1):
		return append(b, `"-Infinity"`...)
	}
	return strconv.AppendFloat(b, f, 'g', -1, 64)
}

// appendString appends s as a JSON string. Invalid UTF-8 becomes U+FFFD,
// so a body is always valid JSON.
func appendString(b []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				b = append(b, '\\', c)
			case c == '\n':
				b = append(b, '\\', 'n')
			case c == '\r':
				b = append(b, '\\', 'r')
			case c == '\t':
				b = append(b, '\\', 't')
			case c < 0x20:
				b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			default:
				b = append(b, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// A run of invalid bytes is one U+FFFD, as strings.ToValidUTF8
			// and metrics.Labels make it.
			b = append(b, `�`...)
			for i++; i < len(s); i++ {
				if r, size := utf8.DecodeRuneInString(s[i:]); r != utf8.RuneError || size != 1 {
					break
				}
			}
			continue
		}
		b = append(b, s[i:i+size]...)
		i += size
	}
	return append(b, '"')
}

// partialRejected reads the rejected count of a partial success answer,
// in either of the forms OTLP/JSON allows for it (string or number); any
// other answer, including an empty one, rejects nothing.
func partialRejected(answer []byte) uint64 {
	var a struct {
		PartialSuccess struct {
			RejectedSpans      json.RawMessage `json:"rejectedSpans"`
			RejectedDataPoints json.RawMessage `json:"rejectedDataPoints"`
		} `json:"partialSuccess"`
	}
	if json.Unmarshal(answer, &a) != nil {
		return 0
	}
	for _, raw := range []json.RawMessage{a.PartialSuccess.RejectedSpans, a.PartialSuccess.RejectedDataPoints} {
		if n, err := strconv.ParseUint(strings.Trim(string(raw), `"`), 10, 64); err == nil {
			return n
		}
	}
	return 0
}

// statusMessage returns the message of an error answer (a google.rpc.Status
// in JSON), or the start of the body, cut to 200 bytes.
func statusMessage(answer []byte) string {
	var st struct {
		Message string `json:"message"`
	}
	msg := string(answer)
	if json.Unmarshal(answer, &st) == nil && st.Message != "" {
		msg = st.Message
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return strings.ToValidUTF8(msg, "�")
}

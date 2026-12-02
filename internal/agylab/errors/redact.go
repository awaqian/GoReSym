// SPDX-License-Identifier: MIT

package errors

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

const (
	MaxInputChars = 32_768
	MaxTextChars  = 6_000
	Redacted      = "[redacted]"
	RedactedRaw   = "[raw content redacted]"
	RedactedURL   = "[redacted-url]"
	Truncated     = "[truncated]"
)

var (
	ErrorCodeRe = regexp.MustCompile(`^[\w.:-]{1,64}$`)
	RequestIDRe = regexp.MustCompile(`^[\w.:-]{1,128}$`)
	rawDumpRe   = regexp.MustCompile(`(?i)\b(?:raw[-_ ]+(?:request|response)(?:[-_ ]+(?:headers|body|payload))?|(?:request|response)[-_ ]+(?:headers|body|payload))\s*[:=]|\b((?:tool[-_ ]+(?:result|output)|prompt|messages|contents|input)\s*[:=])\s*["'{\[]|<(?:!doctype\s+html|html|head|body)\b|\{\s*"[^"\r\n]{1,128}"\s*:`)
	urlRe       = regexp.MustCompile(`(?i)https?://(?:\[[\da-f:.]+\]|[^\s<>"'()\[\]{}])+`)
	cookieRe    = regexp.MustCompile(`(?i)(\b(?:cookie|set-cookie)\b["']?[ \t]*[:=][ \t]*)[^\n]*`)
	authScheme  = regexp.MustCompile(`(?i)\b(?:Bearer[ \t]+[A-Za-z0-9._~+/=-]{8,}|Basic[ \t]+[A-Za-z0-9+/=]{12,})`)
	secretKVRe  = regexp.MustCompile(`(?i)(\b(?:proxy[-_ ]?authorization|authorization|(?:(?:x[-_])?(?:goog[-_]|openai[-_]|anthropic[-_])?)api[-_ ]?key(?: provided)?|(?:access|refresh|id|oauth|bearer)[-_ ]?token|client[-_ ]?secret|password|passwd)\b\]?["']?[ \t]*(?:[:=][ \t]*|\bis[ \t]+))(?:(?:Bearer|Basic)[ \t]+)?(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;)\]}>]+)`)
	tokenRe     = regexp.MustCompile(`\b(?:sk-[\w-]{8,}|(?:gsk_|sess-|xai-)[\w-]{8,}|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|ya29\.[\w.-]{8,}|AIza[\w-]{20,}|1//[\w-]{8,}|eyJ[\w-]{4,}\.eyJ[\w-]{4,}\.[\w-]{4,})\b`)
	emailRe     = regexp.MustCompile(`[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b`)
)

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactedURL
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host + u.Path
}

func redactSummary(value string) string {
	s := strings.TrimSpace(value)
	s = urlRe.ReplaceAllStringFunc(s, redactURL)
	s = cookieRe.ReplaceAllString(s, "${1}"+Redacted)
	s = secretKVRe.ReplaceAllString(s, "${1}"+Redacted)
	s = authScheme.ReplaceAllString(s, Redacted)
	s = tokenRe.ReplaceAllString(s, Redacted)
	if strings.Contains(s, "@") {
		s = emailRe.ReplaceAllString(s, Redacted)
	}
	return s
}

func stripControlChars(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x09 || (c > 0x0a && c < 0x20) || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func splitErrorText(value string) (summary string, dump string) {
	if len(value) > MaxInputChars {
		value = value[:MaxInputChars]
	}
	clipped := stripControlChars(value)
	loc := rawDumpRe.FindStringSubmatchIndex(clipped)
	if loc == nil {
		return redactSummary(clipped), ""
	}
	prefixEnd := loc[0]
	if loc[2] >= 0 && loc[3] > loc[2] {
		prefixEnd = loc[0] + (loc[3] - loc[2])
	}
	return redactSummary(clipped[:prefixEnd]), clipped[loc[0]:]
}

func envelopeDetails(dump string) []string {
	if !strings.HasPrefix(dump, "{") {
		return nil
	}
	var payload map[string]any
	if json.Unmarshal([]byte(dump), &payload) != nil || payload == nil {
		return nil
	}
	errObj, ok := payload["error"].(map[string]any)
	if !ok || errObj == nil {
		return nil
	}
	var out []string
	if code := diagnosticTag(errObj["code"], ErrorCodeRe); code != "" {
		out = append(out, "Error Code: "+code)
	}
	if st := diagnosticTag(errObj["status"], ErrorCodeRe); st != "" {
		out = append(out, "Status: "+st)
	}
	reqID := firstAny(errObj["request_id"], errObj["requestId"], payload["request_id"], payload["requestId"])
	if rid := diagnosticTag(reqID, RequestIDRe); rid != "" {
		out = append(out, "Request ID: "+rid)
	}
	if rawMsg, ok := errObj["message"].(string); ok {
		if msg, _ := splitErrorText(rawMsg); msg != "" {
			out = append(out, msg)
		}
	}
	return out
}

func diagnosticTag(v any, re *regexp.Regexp) string {
	if v == nil {
		return ""
	}
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case float64:
		s = strings.TrimSuffix(strings.TrimSuffix(jsonNumber(t), ".0"), "")
	case int:
		s = intToStr(t)
	case int64:
		s = int64ToStr(t)
	default:
		return ""
	}
	if s == "" || !re.MatchString(s) {
		return ""
	}
	if redactSummary(s) != s {
		return ""
	}
	return s
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func intToStr(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func int64ToStr(i int64) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func firstAny(vals ...any) any {
	for _, v := range vals {
		if v != nil && v != "" {
			return v
		}
	}
	return nil
}

// RedactErrorText redacts tokens, auth headers, URLs with query/credentials, emails, and raw dumps.
func RedactErrorText(value string) string {
	if value == "" {
		return ""
	}
	summary, dump := splitErrorText(value)
	var sanitized string
	if dump != "" {
		var parts []string
		if summary != "" {
			parts = append(parts, summary)
		}
		parts = append(parts, envelopeDetails(dump)...)
		parts = append(parts, RedactedRaw)
		sanitized = strings.Join(parts, "\n")
	} else {
		sanitized = summary
	}
	if len(sanitized) <= MaxTextChars && (dump != "" || len(value) <= MaxInputChars) {
		return sanitized
	}
	cutoff := MaxTextChars - len(Truncated) - 1
	if cutoff < 0 {
		cutoff = 0
	}
	if cutoff < len(sanitized) {
		sanitized = sanitized[:cutoff]
	}
	return strings.TrimRight(sanitized, " \t\n") + "\n" + Truncated
}

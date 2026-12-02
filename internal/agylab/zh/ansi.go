// SPDX-License-Identifier: MIT

package zh

import (
	"io"
	"strings"
)

// TranslateWriter wraps an io.Writer and translates visible English UI phrases to Simplified Chinese
// while preserving ANSI CSI/OSC escape sequences verbatim.
type TranslateWriter struct {
	dst  io.Writer
	dict *Dictionary
	buf  string
}

// NewTranslateWriter creates a streaming ANSI-preserving translator writing to dst.
func NewTranslateWriter(dst io.Writer, dict *Dictionary) *TranslateWriter {
	return &TranslateWriter{dst: dst, dict: dict}
}

func (w *TranslateWriter) Write(p []byte) (int, error) {
	if w.dict == nil {
		return w.dst.Write(p)
	}
	w.buf += string(p)
	for {
		idx := strings.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := w.buf[:idx+1]
		w.buf = w.buf[idx+1:]
		out := translatePreservingANSI(line, w.dict)
		if _, err := io.WriteString(w.dst, out); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

// Flush writes any remaining buffered partial line through the translator.
func (w *TranslateWriter) Flush() error {
	if w.buf == "" {
		return nil
	}
	out := translatePreservingANSI(w.buf, w.dict)
	w.buf = ""
	_, err := io.WriteString(w.dst, out)
	return err
}

func translatePreservingANSI(s string, dict *Dictionary) string {
	var out strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == 0x1b && i+1 < len(s) {
			next := s[i+1]
			if next == '[' {
				// CSI sequence: ESC [ ... <0x40..0x7E>
				j := i + 2
				for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
					j++
				}
				if j < len(s) {
					j++
				}
				out.WriteString(s[i:j])
				i = j
				continue
			}
			if next == ']' {
				// OSC sequence: ESC ] ... (BEL or ESC \)
				j := i + 2
				for j < len(s) {
					if s[j] == 0x07 {
						j++
						break
					}
					if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
						j += 2
						break
					}
					j++
				}
				out.WriteString(s[i:j])
				i = j
				continue
			}
		}
		// Plain text segment until next ESC
		j := i
		for j < len(s) && s[j] != 0x1b {
			j++
		}
		out.WriteString(dict.Translate(s[i:j]))
		i = j
	}
	return out.String()
}

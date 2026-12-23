package ping

import (
	"bytes"
	"errors"
	"testing"

	"github.com/xrjr/mcutils/pkg/networking"
)

func TestParseHandshakeResponseMalformed(t *testing.T) {
	tests := []struct {
		name     string
		response []byte
		expected error
	}{
		{"null JSON", []byte{0x06, 0x00, 0x04, 'n', 'u', 'l', 'l'}, ErrEmptyResponse},
		{"negative packet length", []byte{0xff, 0xff, 0xff, 0xff, 0x0f}, networking.ErrInvalidLength},
		{"huge packet length", []byte{0xff, 0xff, 0xff, 0xff, 0x07}, networking.ErrInvalidLength},
		{"negative string length", []byte{0x06, 0x00, 0xff, 0xff, 0xff, 0xff, 0x0f}, networking.ErrInvalidLength},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseHandshakeResponse(networking.NewInput(bytes.NewReader(test.response)))
			if !errors.Is(err, test.expected) {
				t.Errorf("expected %v, got %v", test.expected, err)
			}
		})
	}
}

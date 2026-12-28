package netutil

import (
	"errors"
	"testing"

	"github.com/onehundredtwentyeight/multiquery/internal/model"
)

func TestClassifyError_CrossPlatformStrings(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		inTLS bool
		want  model.ErrorKind
	}{
		{
			name:  "windows wsarecv aborted during TLS",
			err:   errors.New("read tcp 127.0.0.1:52348->127.0.0.1:52347: wsarecv: An established connection was aborted by the software in your host machine."),
			inTLS: true,
			want:  model.ErrTLSRST,
		},
		{
			name:  "windows wsarecv forcibly closed during TLS",
			err:   errors.New("wsarecv: An existing connection was forcibly closed by the remote host."),
			inTLS: true,
			want:  model.ErrTLSRST,
		},
		{
			name:  "unix connection reset during TCP",
			err:   errors.New("read: connection reset by peer"),
			inTLS: false,
			want:  model.ErrConnReset,
		},
		{
			name:  "broken pipe during TLS",
			err:   errors.New("write: broken pipe"),
			inTLS: true,
			want:  model.ErrTLSRST,
		},
		{
			name:  "timeout during TLS",
			err:   errors.New("read tcp: i/o timeout"),
			inTLS: true,
			want:  model.ErrTLSTimeout,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyError(tc.err, tc.inTLS); got != tc.want {
				t.Errorf("ClassifyError(%q, %v) = %s, want %s", tc.err, tc.inTLS, got, tc.want)
			}
		})
	}
}

package target

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		name          string
		raw           string
		defaultScheme string
		wantHost      string
		wantScheme    string
		wantPort      string
		wantPath      string
		wantURL       string
		wantErr       bool
	}{
		{
			name:       "bare domain",
			raw:        "example.com",
			wantHost:   "example.com",
			wantScheme: "https",
			wantPort:   "443",
			wantPath:   "/",
			wantURL:    "https://example.com/",
		},
		{
			name:       "domain with path",
			raw:        "example.com/linkfile",
			wantHost:   "example.com",
			wantScheme: "https",
			wantPort:   "443",
			wantPath:   "/linkfile",
			wantURL:    "https://example.com/linkfile",
		},
		{
			name:       "domain with path and query",
			raw:        "Example.COM/api/v1/file?token=abc&x=1",
			wantHost:   "example.com",
			wantScheme: "https",
			wantPort:   "443",
			wantPath:   "/api/v1/file?token=abc&x=1",
			wantURL:    "https://example.com/api/v1/file?token=abc&x=1",
		},
		{
			name:       "full http url with port",
			raw:        "http://sub.example.com:8080/test",
			wantHost:   "sub.example.com",
			wantScheme: "http",
			wantPort:   "8080",
			wantPath:   "/test",
			wantURL:    "http://sub.example.com:8080/test",
		},
		{
			name:       "trailing dot domain",
			raw:        "example.com.",
			wantHost:   "example.com",
			wantScheme: "https",
			wantPort:   "443",
			wantPath:   "/",
			wantURL:    "https://example.com/",
		},
		{
			name:       "idn cyrillic domain",
			raw:        "пример.рф/тест",
			wantHost:   "xn--e1afmkfd.xn--p1ai",
			wantScheme: "https",
			wantPort:   "443",
			wantPath:   "/%D1%82%D0%B5%D1%81%D1%82",
			wantURL:    "https://xn--e1afmkfd.xn--p1ai/%D1%82%D0%B5%D1%81%D1%82",
		},
		{
			name:    "empty",
			raw:     "   ",
			wantErr: true,
		},
		{
			name:    "unsupported scheme",
			raw:     "ftp://example.com/file",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw, tc.defaultScheme)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Host != tc.wantHost {
				t.Errorf("Host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("Scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
			if got.Port != tc.wantPort {
				t.Errorf("Port = %q, want %q", got.Port, tc.wantPort)
			}
			if got.Path != tc.wantPath {
				t.Errorf("Path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.URL != tc.wantURL {
				t.Errorf("URL = %q, want %q", got.URL, tc.wantURL)
			}
		})
	}
}

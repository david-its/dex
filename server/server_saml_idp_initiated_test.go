package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

// mockSAMLIdPConnector recognizes the SAML responses equal to its issuer.
type mockSAMLIdPConnector struct {
	mockSAMLRefreshConnector
	issuer string
}

func (m *mockSAMLIdPConnector) IsIdPResponse(samlResponse string) (bool, error) {
	if samlResponse == "malformed" {
		return false, errors.New("malformed response")
	}
	return samlResponse == m.issuer, nil
}

func TestSAMLIdPInitiatedLogin(t *testing.T) {
	tests := []struct {
		name         string
		client       storage.Client
		relayState   string
		samlResponse string
		// wantRedirect is the expected Location, or empty when the request is
		// refused with a 400.
		wantRedirect string
	}{
		{
			name: "redirects with the matching connector",
			client: storage.Client{
				ID:                          "idp-client",
				SAMLIDPInitiatedRedirectURI: "https://app.example.com/login-saml?tenant=a b",
			},
			samlResponse: "idp-b",
			wantRedirect: "https://app.example.com/login-saml?connector_id=saml-b&tenant=a+b",
		},
		{
			name: "only considers the client's allowed connectors",
			client: storage.Client{
				ID:                          "idp-client",
				SAMLIDPInitiatedRedirectURI: "https://app.example.com/login-saml",
				AllowedConnectors:           []string{"saml-a"},
			},
			samlResponse: "idp-b",
		},
		{
			name:         "client without a redirect URI",
			client:       storage.Client{ID: "idp-client"},
			samlResponse: "idp-a",
		},
		{
			name: "no connector matches",
			client: storage.Client{
				ID:                          "idp-client",
				SAMLIDPInitiatedRedirectURI: "https://app.example.com/login-saml",
			},
			samlResponse: "idp-unknown",
		},
		{
			name: "malformed response",
			client: storage.Client{
				ID:                          "idp-client",
				SAMLIDPInitiatedRedirectURI: "https://app.example.com/login-saml",
			},
			samlResponse: "malformed",
		},
		{
			name: "relay state that isn't a client takes the regular flow",
			client: storage.Client{
				ID:                          "idp-client",
				SAMLIDPInitiatedRedirectURI: "https://app.example.com/login-saml",
			},
			relayState:   "unknown-auth-request",
			samlResponse: "idp-a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpServer, server := newTestServer(t, nil)
			defer httpServer.Close()

			registerTestConnector(t, server, "saml-a", &mockSAMLIdPConnector{issuer: "idp-a"})
			registerTestConnector(t, server, "saml-b", &mockSAMLIdPConnector{issuer: "idp-b"})
			require.NoError(t, server.storage.CreateClient(t.Context(), tt.client))

			relayState := tt.relayState
			if relayState == "" {
				relayState = tt.client.ID
			}
			form := url.Values{"RelayState": {relayState}, "SAMLResponse": {tt.samlResponse}}
			req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			server.ServeHTTP(rr, req)

			if tt.wantRedirect == "" {
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				return
			}
			require.Equal(t, http.StatusSeeOther, rr.Code, rr.Body.String())
			require.Equal(t, tt.wantRedirect, rr.Header().Get("Location"))
		})
	}
}

var _ connector.SAMLIdPInitiatedConnector = (*mockSAMLIdPConnector)(nil)

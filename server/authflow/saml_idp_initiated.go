package authflow

// saml_idp_initiated.go handles SAML IdP-initiated login: a SAML response the
// identity provider POSTs to the callback without Dex having asked for it.

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/dexidp/dex/connector"
	conns "github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/storage"
)

// handleSAMLIdPInitiated handles a SAML POST whose RelayState is a client ID
// rather than an auth request ID, and reports whether it did.
//
// Such a response isn't bound to any request Dex made, so it is never accepted
// as a login. It is only used to find the connector of the identity provider
// that issued it. The user is then sent to the client's IdP-initiated redirect
// URI with that connector's ID, and the client starts a regular login with it,
// which the identity provider completes from its existing session.
func (h *Handler) handleSAMLIdPInitiated(w http.ResponseWriter, r *http.Request, relayState string) bool {
	ctx := r.Context()

	client, err := h.Storage.GetClient(ctx, relayState)
	if errors.Is(err, storage.ErrNotFound) {
		return false
	}
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get client", "client_id", relayState, "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Database error.")
		return true
	}
	if client.SAMLIDPInitiatedRedirectURI == "" {
		h.Logger.ErrorContext(ctx, "SAML IdP-initiated login is not enabled for client", "client_id", client.ID)
		h.renderError(r, w, http.StatusBadRequest, "SAML IdP-initiated login is not supported for this client.")
		return true
	}
	redirectURI, err := url.Parse(client.SAMLIDPInitiatedRedirectURI)
	if err != nil {
		h.Logger.ErrorContext(ctx, "invalid SAML IdP-initiated redirect URI", "client_id", client.ID, "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Invalid client configuration.")
		return true
	}

	storageConnectors, err := h.Storage.ListConnectors(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to list connectors", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Database error.")
		return true
	}

	samlResponse := r.PostFormValue("SAMLResponse")
	for _, c := range conns.Filter(storageConnectors, client.AllowedConnectors) {
		conn, err := h.Connectors.Get(ctx, c.ID)
		if err != nil {
			// A connector that fails to open can't have issued the response.
			h.Logger.ErrorContext(ctx, "failed to get connector", "connector_id", c.ID, "err", err)
			continue
		}
		samlConn, ok := conn.Connector.(connector.SAMLIdPInitiatedConnector)
		if !ok {
			continue
		}
		match, err := samlConn.IsIdPResponse(samlResponse)
		if err != nil {
			h.Logger.ErrorContext(ctx, "invalid SAML response", "connector_id", c.ID, "err", err)
			h.renderError(r, w, http.StatusBadRequest, "Invalid SAML response.")
			return true
		}
		if !match {
			continue
		}

		q := redirectURI.Query()
		q.Set("connector_id", c.ID)
		redirectURI.RawQuery = q.Encode()
		h.Logger.InfoContext(ctx, "redirecting SAML IdP-initiated login to client", "client_id", client.ID, "connector_id", c.ID)
		http.Redirect(w, r, redirectURI.String(), http.StatusSeeOther)
		return true
	}

	h.Logger.ErrorContext(ctx, "no connector matches the SAML IdP-initiated response", "client_id", client.ID)
	h.renderError(r, w, http.StatusBadRequest, "Requested resource does not exist.")
	return true
}

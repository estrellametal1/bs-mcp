# Isolated OAuth and published app record

Issuer: https://example.com
Resource: https://example.com/mcp
Discovery: /.well-known/oauth-authorization-server and /.well-known/oauth-protected-resource/mcp
Endpoints: /oauth/register, /oauth/authorize, /oauth/wait, /oauth/token, /oauth/revoke

Dynamic client registration, S256PKCE, exact callback/resource validation, local owner consent, hash-only bearer/client-secret storage, refresh rotation and replay revocation are implemented. Pending codes use current-user DPAPI. OAuth grants never create device grants. Initial device authorization derives only from Owner's explicit Phase A mission; workspace membership does not grant execution.

The owner-local CLI must approve the exact pending request and intended principal with a mission reference. There is no public approval endpoint. Distinct principal values are owner and peer. User-supplied peer names are not authentication. Broker peers bind to the authenticated OAuth client; replies, inbox reads, thread/status reads and receipts enforce that binding.

Actual app:
- Name: Deus OS — Command Center
- AppID: <APP_ID>
- Business workspace: <WORKSPACE_ID>
- Published/enabled with22tools through authenticated administration UI.
- Owner actual app clientID: <CLIENT_ID> (public identifier, not a credential).
- Owner actual grantID: <GRANT_ID>.
- Actual ordinary Chat and native connector tools passed. Peer's real account has not been enrolled/tested.

Scopes:
- deus:command: full catalog, still requiring destination-device grants.
- deus:messages: broker-only catalog and server-side execution/control denial.

Separate owner/SYSTEM restricted runtime contains isolated OAuth/job/broker databases and DPAPI encrypted tunnel credential. Source releases exclude all runtime stores. Reports contain public client/grantIDs and receipts, not bearer/refresh tokens, client secrets or tunnel tokens. An authorized administrator shell is explicitly not a credential sandbox; messages-only peer credentials must not receive command scope without owner authorization.

Detailed receipts: ../evidence/final_live_readback.json, ../evidence/actual_installed_connector_receipts.json, ../evidence/chatgpt_live_acceptance.txt. Fixture-based OAuth tests and actual app acceptance are separately identified in ../VERIFICATION_RESULTS.json.


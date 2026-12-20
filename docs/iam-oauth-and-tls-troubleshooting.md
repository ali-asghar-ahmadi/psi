# IAM OAuth and TLS troubleshooting

## IAM OAuth authentication

Psi can use OAuth 2.0 tokens as XMPP credentials. Configure the IAM endpoints,
client credentials, audience, scope, and token type in the account's IAM
authentication settings. The selected token is sent using the account's
configured SASL mechanism. Keep the token endpoint on HTTPS.

The OAuth redirect URI is global because it is shared by all accounts. Set it
in **Options > Advanced > IAM OAuth redirect URI** and use the exact same URI
in the IAM application's callback configuration. The default is
`psi-oauth://callback`. A custom URI must use a custom scheme and must not
contain a query or fragment.

### Register a custom callback scheme on Linux

The operating system must associate the URI scheme with Psi for the browser to
deliver the IAM callback. From the repository source tree, run the helper after
saving the redirect URI in Psi:

```sh
python3 linux/register-oauth-scheme.py 'com.example.psi:/oauth/callback'
```

If Psi is not available as `psi-plus` or `psi` in `PATH`, provide its executable
path:

```sh
python3 linux/register-oauth-scheme.py \
  'com.example.psi:/oauth/callback' \
  --executable /path/to/psi-plus
```

The script registers a desktop handler and MIME association for the current
user; it does not require administrator privileges. It remembers the previous
scheme registered by this helper and removes that handler association when run
again with a different scheme. Run it again whenever the callback scheme
changes. The URI passed to the script must exactly match the URI configured in
Psi and IAM.

## Direct TLS handshake failures

**Direct TLS** starts TLS immediately after the TCP connection is established.
It is different from STARTTLS, where the client first exchanges plaintext
XMPP stream data and then upgrades the connection. In Psi, Direct TLS is
available with a manually configured server host and port.

An OpenSSL test must use the same TCP endpoint and TLS server name that Psi
uses. For a Direct TLS listener, use:

```sh
openssl s_client \
  -connect xmpp.example.net:5223 \
  -servername xmpp.example.net \
  -showcerts -state -brief
```

Do not add `-starttls xmpp` for a Direct TLS listener. Use that option only
when testing a plaintext XMPP listener that advertises STARTTLS.

An alert such as `tlsv1 alert internal error` (alert number 80) means that the
TLS peer reported an internal error during the handshake. The log line that
Psi configured IAM SASL is emitted while setting up authentication; it does
not show that the TLS handshake completed. A TLS handshake failure occurs
before XMPP stream negotiation and SASL authentication.

If OpenSSL succeeds but Psi fails, compare the exact destination address,
port, and SNI name. Also compare the certificate chain and negotiated TLS
version and cipher. OpenSSL and Psi may use different TLS implementations,
providers, trust stores, and cipher configuration; success with OpenSSL does
not by itself confirm that the Psi TLS backend can negotiate with the server.
Check that Psi has a working QCA TLS provider and that its certificate and
hostname checks pass. Do not disable certificate validation to work around a
handshake failure.

When the server is behind a TLS-terminating proxy, verify which side accepts
the client's TLS connection and which protocol the proxy uses to reach the
XMPP server. Psi's optional PROXY protocol v1 header is sent **after** a
successful Direct TLS handshake and before XMPP data. It requires a direct
connection without an HTTP or SOCKS connection proxy. Confirm that this
ordering and topology match the listener's configuration.

When reporting a failure, include the Psi version, TLS mode, configured host
and port, whether SNI differs from the connection host, and the relevant
handshake logs. Redact access tokens, client secrets, and other credentials.

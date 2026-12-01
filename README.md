# agent-creds

A demo of using IAM **trusted identity propagation (TIP)** to tell AWS whether an
engineer, or an AI agent working for them, is behind each role session. With
that, CloudTrail can attribute every action to a specific agent conversation,
and IAM policies can treat agents differently from the people they work for.

```
 engineer's Mac                                   AWS (us-east-1)
┌──────────────────────────┐  mTLS (Secure   ┌────────────┐  OAC   ┌───────────────────────┐
│ aws CLI / SDK            │  Enclave key)   │ idp.DOMAIN │ SigV4  │ Web Function (Go IdP) │
│   credential_process ──► agent-creds ─────►│  mTLS      ├───────►│  "api" endpoint       │
│                          │                 │  required  │        │  1. mint OIDC token   │
│ ~/.agent-creds/cache     │◄────────────────┤            │◄───────┤     (KMS RSA-2048)    │
│  (sealed by a Secure     │  credentials    └────────────┘        │  2. AssumeRoleWith-   │
│   Enclave key)           │                                       │     WebIdentity ──────┼──► STS
└──────────────────────────┘                                       │  "issuer" endpoint    │◄── issuer.DOMAIN ◄── STS fetches
                                                                   │  (public JWKS)        │    (no mTLS)         our keys
                                                                   └───────────────────────┘
```

Both names are CloudFront distributions under a domain you choose. STS can't
present a client certificate, so the issuer gets its own distribution without mTLS.

## How it works

1. **Enrolment** (once per Mac). `agent-creds enrol` creates a key in the Secure
   Enclave and prints a request: the user name, the Mac's serial number and the
   public key, signed by that key and attested by Apple's App Attest (proving a
   genuine, signed copy of agent-creds made it). An admin runs `admin approve`,
   which checks all of that and issues a client certificate. The engineer saves
   it with `agent-creds complete-enrolment`.
2. **Credential requests.** The AWS CLI runs `agent-creds credential-process`.
   It looks for AI agents' environment variables, then for an agent's
   executable (`amp`, `claude`, `codex`, ...) among its ancestor processes (see
   [cli/detect.go](cli/detect.go)), and calls the IdP over mTLS with the role
   ARN and what it found. `agent_evidence` records which kind of evidence it
   was: `env`; `process-path` (the kernel-reported executable path);
   `process-argv` (the script an interpreter such as node or python is
   running, or its argv[0], for agents installed from npm or pip); or the
   weakest, `process-name`, used only when the path is unreadable.
3. **The IdP** ([idp/main.go](idp/main.go)) reads the client certificate that
   CloudFront forwards, mints an OIDC token whose claims say who asked and
   through which agent, and immediately exchanges it with STS.
4. **TIP** copies the claims into the role session:

   | Token claim      | Session context key                                       |
   | ---------------- | --------------------------------------------------------- |
   | `sub`            | `aws:OriginIdentity/Subject` (the engineer)               |
   | `agent`          | `aws:TransactionContext/IdentityProvider/agent`           |
   | `agent_session`  | `aws:TransactionContext/IdentityProvider/agent_session`   |
   | `agent_evidence` | `aws:TransactionContext/IdentityProvider/agent_evidence`  |
   | `device_serial`  | `aws:TransactionContext/IdentityProvider/device_serial`   |

   `agent` and `agent_session` are left out when no agent (or no session ID) was
   detected, so a policy tests for an engineer working directly with a `Null`
   condition on `agent`.

5. **Caching.** Credentials are cached per *(role, agent, agent session)*,
   encrypted with Apple's ECIES (ECDH with a Secure Enclave key, then AES-GCM).
   That tuple is encrypted and authenticated along with them, so credentials
   sealed for one agent conversation are never used for another, nor for the
   engineer.

The demo bucket's policy ([template.yaml](template.yaml)) lets everyone using
the role read `shared/`, but only the engineer, not their agents, read
`humans-only/`.

## Try it

```sh
# Deploy the IdP (needs Go, and an AWS CLI new enough to know about lambda-web)
AWS_PROFILE=... ./deploy.sh agent-creds.example.com Z0123456789ABC   # a domain in that Route 53 zone

# Build and sign the CLI (App Attest needs a provisioning profile for the app ID)
IDENTITY="Apple Development: ..." PROFILE=path/to/profile.provisionprofile cli/build.sh sign
ln -s "$PWD/build/agent-creds.app/Contents/MacOS/agent-creds" ~/bin/

# Enrol
agent-creds enrol > request.json
go run ./admin approve request.json > cert.pem    # the admin's half
agent-creds complete-enrolment cert.pem
```

Then add a profile to `~/.aws/config`, using the stack's outputs:

```ini
[profile demo]
region = us-east-1
credential_process = /Users/you/bin/agent-creds credential-process --idp https://idp.agent-creds.example.com --role-arn arn:aws:iam::111122223333:role/agent-creds-demo
```

### Across accounts

TIP context follows role chains to other accounts in the same AWS
organization. [cross-account.yaml](cross-account.yaml) is a role and bucket for
a second account; the demo role may assume it, and the bucket applies the same
`humans-only/` rule to the chained session. Use it with a profile like:

```ini
[profile lab]
role_arn = arn:aws:iam::444455556666:role/agent-creds-cross-account
source_profile = demo
```

But note that the AWS CLI caches the chained credentials in `~/.aws/cli/cache`
keyed by the profile, not by who asked, so an agent can be handed credentials
the engineer obtained (and vice versa). agent-creds keeps the first hop apart;
the CLI's cache doesn't keep the second hop apart.

## Reproducible builds

The CLI is written in Go and calls Security.framework (Secure Enclave keys),
DeviceCheck (App Attest) and IOKit (serial number) through
[purego](https://github.com/ebitengine/purego) rather than cgo. So the build
needs no Xcode or Apple SDK, and the same source and Go toolchain (pinned in
`go.mod`) produce the same bytes on any machine, including Linux.

Signing is the only step that needs our identity. To check that a signed
`agent-creds.app` was built from a given commit, check it out and run:

```sh
cli/build.sh verify /path/to/agent-creds.app
```

This builds the binary, gives both copies the same ad hoc signature in place of
their real ones, and compares them byte for byte.

## Not production-grade

- The enrolment CA's key is in KMS (`admin init` creates it), but anyone allowed
  `kms:Sign` on it can issue certificates. Restrict that in its key policy.
- There is no certificate revocation. CloudFront Connection Functions with a
  KeyValueStore could reject revoked serial numbers.
- Agent detection relies on environment variables, which a process can unset,
  and executable names, which a process can avoid by renaming or re-parenting
  itself. It catches agents that aren't trying to hide, which is what
  attribution needs; it isn't a security boundary against a hostile agent.
- The IdP trusts the `CloudFront-Viewer-Cert-Pem` header. Only CloudFront can
  reach the `api` endpoint, but so can any IAM principal granted
  `lambda:InvokeWebFunctionEndpoint` on it, so keep that permission tight.

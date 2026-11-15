# Design decisions

Each entry was settled on the user's delegation 2026-11-15. Entries marked **Review with the user**
are the debatable ones.

## Algorithms: HS256 and HS512

Only the HMAC algorithms are supported. They need one shared secret and no key parsing, which suits
a service that signs and verifies its own tokens. `none` and the asymmetric algorithms are not
offered; a token naming an algorithm the verifier was not given is refused.

## Key length

A key shorter than the hash output, 32 bytes for HS256 and 64 for HS512 (RFC 7518 § 3.2), traps when
the signer or verifier is made, not when a token is first handled. **Review with the user**: a
trap forbids short keys outright, where an error value would let a program choose.

## `requireExpiry` defaults to true

A verifier refuses a token with no `exp` (`MissingClaim("exp")`) unless it is made with
`requireExpiry = false`. A token that never expires is rarely intended. **Review with the user.**

## A token with `aud` and a verifier with no audience

The token is refused (`WrongAudience`). RFC 7519 § 4.1.3 requires a verifier that does not identify
itself with a value in `aud` to reject a token that has one.

## `crit` and duplicate members

A header with `crit` is refused, since no extension is understood. A header or payload with a
duplicate member is refused, because parsers disagree over which one wins.

## Signature before payload

The header's algorithm is checked, then the signature, and only then is the payload decoded, so
nothing of a forged payload is ever parsed.

## `iat` is read, not checked

`iat` is carried in `Claims` but no verification depends on it: RFC 7519 makes it informational.

## Times outside `Instant`

A time claim whose value falls outside the range of `Instant` is `BadClaim`, not a trap.

## Readable field names, whole-second times

`Claims` fields are spelt out (`issuer`, `subject`, `expires`) rather than `iss`, `sub`, `exp`. Times
are written as whole seconds, as RFC 7519's NumericDate allows.

## Custom claims and registered claims

A custom value may set a registered claim the `Claims` leave unset. Setting the same registered
claim in both traps at signing.

## 401 does not say why

A refused request is answered `401` with no reason in the body or the challenge beyond
`error="invalid_token"`, so a client learns nothing about which check failed. A malformed `Bearer`
header gets `401 invalid_token`, not RFC 6750 § 3.1's `400 invalid_request`. **Review with the
user**: the RFC's `400` is more exact, at the cost of a second refusal shape.

## The verified token reaches the handler

`bearer` hands the `Token` to the handler with `request.withValue(token)`; the handler reads it with
`request.value[Token]()`. A request outside `bearer` carries none. No `claims(request)` helper is
added: `request.value[Token]()` followed by `.claims` reads as clearly.

## The http module is not a gated feature

`dev.avinlang.jwt.http` is part of the package and is always built. It imports only the standard
library's HTTP server, so a program that does not use it pays nothing.

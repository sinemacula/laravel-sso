# Changelog

## [0.2.2](https://github.com/sinemacula/laravel-sso/compare/v0.2.1...v0.2.2) (2026-12-25)


### Bug Fixes

* refuse a saml assertion without an audience restriction ([#143](https://github.com/sinemacula/laravel-sso/issues/143)) ([1e30bb7](https://github.com/sinemacula/laravel-sso/commit/1e30bb741e1af83f774a8a5c6b0d42c121165b57))
* require simplesamlphp/saml2 6.3.7 ([#142](https://github.com/sinemacula/laravel-sso/issues/142)) ([206e824](https://github.com/sinemacula/laravel-sso/commit/206e8249c9e28c68cd073b3aa92201b395d2292b))

## [0.2.1](https://github.com/sinemacula/laravel-sso/compare/v0.2.0...v0.2.1) (2026-12-16)


### Bug Fixes

* require simplesamlphp/saml2 6.2.10 ([#139](https://github.com/sinemacula/laravel-sso/issues/139)) ([98081c1](https://github.com/sinemacula/laravel-sso/commit/98081c11699e29bd1084fa638e92d9195f7920de))

## [0.2.0](https://github.com/sinemacula/laravel-sso/compare/v0.1.0...v0.2.0) (2026-11-22)


### Features

* accept aes-256-gcm encrypted saml assertions ([#125](https://github.com/sinemacula/laravel-sso/issues/125)) ([b956881](https://github.com/sinemacula/laravel-sso/commit/b95688148082ec3d20401e8d3fc5b2c33f9ec7ee))


### Bug Fixes

* allow guzzle 8 ([#123](https://github.com/sinemacula/laravel-sso/issues/123)) ([7226e38](https://github.com/sinemacula/laravel-sso/commit/7226e382c08dc7d79501f4e089c95b05bee8c4bf))
* verify saml signatures over nested default namespaces ([#124](https://github.com/sinemacula/laravel-sso/issues/124)) ([479f377](https://github.com/sinemacula/laravel-sso/commit/479f377f4764d2398d8da378f6a086ec2195eea2))

## 0.1.0 (2026-11-21)

First release. Tenant single sign-on for Laravel over SAML 2.0 and OpenID Connect: each tenant signs its people in
through its own identity provider, and the package hands the application a verified, single-use handoff to sign them in
with.

### Features

* SAML 2.0 and OpenID Connect drivers, including signed and encrypted SAML assertions
* tenant connections with settings, keys, metadata and administration events
* domain claims with verification, rechecks and enforcement
* discovery, authorisation requests, completion and single-use handoff codes
* linking, just-in-time provisioning, re-authentication and assurance evidence
* connection freshness and a policy version that changes with the connections that satisfy it
* pruning, scheduled checks and `sso:check`, which other packages can extend
* contract test kits for the seams a binder implements, and exported context keys and operation names

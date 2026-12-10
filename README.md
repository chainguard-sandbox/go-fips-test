<!--
SPDX-FileCopyrightText: 2026 Chainguard, Inc

SPDX-License-Identifier: Apache-2.0
-->

# go-fips-test

Test that Go binary is using a FIPS validated cryptographic module

Two implementation available in portable C and Go.

This utility is able to identify binaries that use:

- [Geomys](https://go.dev/doc/security/fips140) cryptographic module v1.0.0 (`GOFIPS140=v1.0.0-c2097c7c`, CMVP #5247)
- Go Cryptographic Module v1.26.0 (`GOFIPS140=v1.26.0-cd900eea`, CMVP #5581 with ESV #E318)
- [microsoft/go](https://github.com/microsoft/go)'s systemcryptography experiment and thus access FIPS crypgraphic module via OpenSSL.
- no cryptrography, if build preserves symbols tables (compiled without `-ldflags`, or with `-ldflags -w`, specifically without using `-s`)

Example outputs are below

## Geomys binaries

Example output for a go binary that is compiled using [Geomys](https://go.dev/doc/security/fips140) cryptographic module

```shell
go-fips-test: go1.26.3
	path	github.com/chainguard-sandbox/go-fips-test
	mod	github.com/chainguard-sandbox/go-fips-test	v0.0.0-20260518100633-ff1998689a15+dirty
	build	-buildmode=exe
	build	-compiler=gc
	build	-ldflags=-w
	build	-tags=fips140v1.0
	build	DefaultGODEBUG=fips140=on
	build	CGO_ENABLED=1
	build	CGO_CFLAGS=
	build	CGO_CPPFLAGS=
	build	CGO_CXXFLAGS=
	build	CGO_LDFLAGS=
	build	GOARCH=amd64
	build	GOFIPS140=v1.0.0-c2097c7c
	build	GOOS=linux
	build	GOAMD64=v1
	build	vcs=git
	build	vcs.revision=ff1998689a15cc90b36eedd18bcae9fe361ddadb
	build	vcs.time=2026-05-18T10:06:33Z
	build	vcs.modified=true

Binary is using CMVP #5247 with no assurance of the minimum strength of generated SSPs (e.g. keys)
```

## Go Cryptographic Module v1.26.0 binaries

Example output for a go binary that is compiled with `GOFIPS140=v1.26.0-cd900eea`, using the [CMVP #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) validated module. This module always uses the kernel-independent entropy source [#E318](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/318).

```shell
go-fips-test: go1.27.5
	path	github.com/chainguard-sandbox/go-fips-test
	mod	github.com/chainguard-sandbox/go-fips-test	v1.0.7+dirty
	build	-buildmode=exe
	build	-compiler=gc
	build	-ldflags=-w
	build	-tags=fips140v1.26
	build	DefaultGODEBUG=fips140=on,tracebacklabels=0,x509sslcertoverrideplatform=0
	build	CGO_ENABLED=1
	build	CGO_CFLAGS=
	build	CGO_CPPFLAGS=
	build	CGO_CXXFLAGS=
	build	CGO_LDFLAGS=
	build	GOARCH=amd64
	build	GOFIPS140=v1.26.0-cd900eea
	build	GOOS=linux
	build	GOAMD64=v1
	build	vcs=git
	build	vcs.revision=bec6f4daa3d470fc035075439fc61c5ef3f62b49
	build	vcs.time=2026-12-06T14:55:20Z
	build	vcs.modified=true

Binary is using CMVP #5581 with kernel-independent entropy source #E318
```

## Systemcrypto binaries

Example output for a go binary that is compiled using [microsoft/go](https://github.com/microsoft/go) toolchain

```shell
go-fips-test: go1.26.3
	path	github.com/chainguard-sandbox/go-fips-test
	mod	github.com/chainguard-sandbox/go-fips-test	(devel)
	build	microsoft_systemcrypto=1
	build	microsoft_toolset_version=go1.26.3-microsoft
	build	-buildmode=exe
	build	-compiler=gc
	build	DefaultGODEBUG=fips140=on
	build	CGO_ENABLED=1
	build	CGO_CFLAGS=
	build	CGO_CPPFLAGS=
	build	CGO_CXXFLAGS=
	build	CGO_LDFLAGS=
	build	GOARCH=amd64
	build	GOFIPS140=latest
	build	GOOS=linux
	build	GOAMD64=v1

Binary is using OpenSSL, check status with openssl-fips-test
```

## No cryptography used

Example output for a go binary that is compiled with a symbols table and does not use any cryptography

```shell
go-fips-test: go1.26.3
	path	github.com/chainguard-sandbox/go-fips-test
	mod	github.com/chainguard-sandbox/go-fips-test	v0.0.0-20260518100633-ff1998689a15+dirty	
	build	-buildmode=exe
	build	-compiler=gc
	build	-trimpath=true
	build	CGO_ENABLED=0
	build	GOARCH=amd64
	build	GOOS=linux
	build	GOAMD64=v2
	build	vcs=git
	build	vcs.revision=ff1998689a15cc90b36eedd18bcae9fe361ddadb
	build	vcs.time=2026-05-18T10:06:33Z
	build	vcs.modified=true

Binary is not using any cryptography, which is FIPS compliant. (verified symbols table)
```

## No cryptographic module in use

Binary that does not use a cryptographic module. Note that this binary is built without symbols table (`-ldflags="-w -s"`), hence symbols table inspection cannot be performed.

```shell
./go-fips-test: go1.26.3
	path	github.com/chainguard-sandbox/go-fips-test
	mod	github.com/chainguard-sandbox/go-fips-test	v0.0.0-20260518100633-ff1998689a15+dirty
	build	-buildmode=exe
	build	-compiler=gc
	build	-ldflags="-w -s"
	build	CGO_ENABLED=1
	build	CGO_CFLAGS=
	build	CGO_CPPFLAGS=
	build	CGO_CXXFLAGS=
	build	CGO_LDFLAGS=
	build	GOARCH=amd64
	build	GOOS=linux
	build	GOAMD64=v1
	build	vcs=git
	build	vcs.revision=ff1998689a15cc90b36eedd18bcae9fe361ddadb
	build	vcs.time=2026-05-18T10:06:33Z
	build	vcs.modified=true

Binary does not use a validated cryptographic module. Unknown if cryptography is in use. (no symbols table)
```

## Not a go binary

Binary that is not written in Go language, for example an ELF C binary

```shell
go-fips-test: missing .go.buildinfo section
```

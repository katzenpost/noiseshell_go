PORTNAME=	noiseshell
PORTVERSION=	0.0.0.20261210
PORTREVISION=	1
CATEGORIES=	security net

MAINTAINER=	ports@FreeBSD.org
COMMENT=	Remote shell and file transfer over Noise and PQ Noise
WWW=		https://github.com/katzenpost/noiseshell_go

LICENSE=	AGPLv3
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		go:1.27+,modules
USE_RC_SUBR=	noiseshd

# No release tag yet: the module is fetched from proxy.golang.org at a
# pseudo-version (go list -m github.com/katzenpost/noiseshell_go@<commit>).
# At the first tag, set DISTVERSIONPREFIX=v, DISTVERSION=<tag> and drop the
# @version below.
GO_MODULE=	github.com/katzenpost/noiseshell_go@v0.0.0-20261210134412-29e65a0e9105
GO_TARGET=	./cmd/noisesh \
		./cmd/noiseshd:${PREFIX}/sbin/noiseshd \
		./cmd/noisesh-agent \
		./cmd/noisesh-keygen
# The version string, and the system configuration directory under
# ${PREFIX}/etc rather than /etc (noiseshd's default --config, host key,
# protocols and authorized.d all derive from it).
GO_LDFLAGS=	-X ${GO_MODNAME}/internal/version.Version=${PORTVERSION} \
		-X ${GO_MODNAME}/config.SystemConfigDir=${ETCDIR}

# hpqc's CTIDH legs are cgo, so CGO_ENABLED stays 1 (the USES=go
# default). A package must run on any amd64, so use highctidh's portable
# field arithmetic instead of its x86-64 assembly.
CGO_ENABLED=	1
CGO_CFLAGS+=	-DHIGHCTIDH_PORTABLE=1

ETCDIR=		${PREFIX}/etc/noisesh
SUB_FILES=	noiseshd.toml.sample pkg-message
SUB_LIST+=	ETCDIR=${ETCDIR}

# The key and transport roles' service account (privsep.ServiceUser).
# 829 is unassigned in ${PORTSDIR}/UIDs; upstreaming to the ports tree
# means requesting an official id there instead of these local files.
USERS=		noisesh
GROUPS=		noisesh
UID_FILES=	${PORTSDIR}/UIDs ${.CURDIR}/../../UIDs
GID_FILES=	${PORTSDIR}/GIDs ${.CURDIR}/../../GIDs

_BINS=		noisesh noisesh-agent noisesh-keygen noiseshd

post-install:
	${MKDIR} ${STAGEDIR}${ETCDIR}/protocols ${STAGEDIR}${ETCDIR}/authorized.d
	${INSTALL_DATA} ${WRKDIR}/noiseshd.toml.sample ${STAGEDIR}${ETCDIR}/noiseshd.toml.sample
	${MKDIR} ${STAGEDIR}${PREFIX}/share/bash-completion/completions \
		${STAGEDIR}${PREFIX}/share/zsh/site-functions \
		${STAGEDIR}${PREFIX}/share/fish/vendor_completions.d
.for b in ${_BINS}
	${INSTALL_DATA} ${WRKSRC}/completions/bash/${b} \
		${STAGEDIR}${PREFIX}/share/bash-completion/completions/${b}
	${INSTALL_DATA} ${WRKSRC}/completions/zsh/_${b} \
		${STAGEDIR}${PREFIX}/share/zsh/site-functions/_${b}
	${INSTALL_DATA} ${WRKSRC}/completions/fish/${b}.fish \
		${STAGEDIR}${PREFIX}/share/fish/vendor_completions.d/${b}.fish
.endfor

.include <bsd.port.mk>

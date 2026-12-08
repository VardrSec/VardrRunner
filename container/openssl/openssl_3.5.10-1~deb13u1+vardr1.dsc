Format: 3.0 (quilt)
Source: openssl
Binary: openssl, openssl-provider-legacy, openssl-provider-fips, libssl3t64, libcrypto3-udeb, libssl3-udeb, libssl-dev, libssl-doc
Architecture: any all
Version: 3.5.10-1~deb13u1+vardr1
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Uploaders: Christoph Martin <christoph.martin@uni-mainz.de>, Kurt Roeckx <kurt@roeckx.be>, Sebastian Andrzej Siewior <sebastian@breakpoint.cc>
Homepage: https://openssl-library.org
Standards-Version: 4.7.2
Vcs-Browser: https://salsa.debian.org/debian/openssl
Vcs-Git: https://salsa.debian.org/debian/openssl.git
Testsuite: autopkgtest
Testsuite-Triggers: perl
Build-Depends: debhelper-compat (= 13), dpkg-dev (>= 1.22.5), libzstd-dev, zlib1g-dev
Package-List:
 libcrypto3-udeb udeb debian-installer optional arch=any profile=!noudeb
 libssl-dev deb libdevel optional arch=any
 libssl-doc deb doc optional arch=all
 libssl3-udeb udeb debian-installer optional arch=any profile=!noudeb
 libssl3t64 deb libs optional arch=any
 openssl deb utils optional arch=any
 openssl-provider-fips deb utils optional arch=any
 openssl-provider-legacy deb utils optional arch=any
Checksums-Sha1:
 ac76a8328b88684130bd89ade4ae30e2627fe0ab 53337293 openssl_3.5.10.orig.tar.gz
 4fec328bb9c02833d9085c4b3969101523cf7868 931 openssl_3.5.10.orig.tar.gz.asc
 3dfc59da59300c6de2ca35b976b825df4f6e5c13 65864 openssl_3.5.10-1~deb13u1+vardr1.debian.tar.xz
Checksums-Sha256:
 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 53337293 openssl_3.5.10.orig.tar.gz
 4e5d2a47208b18db1859b1c612bdb09b57a53c2941b643ace215081a0582798d 931 openssl_3.5.10.orig.tar.gz.asc
 f51f3841395354c26d8b305f4bad3a24eab0a8405a918f38e6cc8ae1c5fb7a2e 65864 openssl_3.5.10-1~deb13u1+vardr1.debian.tar.xz
Files:
 ebbfe2ff0ac92e8e87f6f493009c1e95 53337293 openssl_3.5.10.orig.tar.gz
 4b9567fdf328a8ac4cbf1c33e3974a1c 931 openssl_3.5.10.orig.tar.gz.asc
 9c8258f9466681101a95064a991122a2 65864 openssl_3.5.10-1~deb13u1+vardr1.debian.tar.xz

# SPDX-License-Identifier: GPL-2.0-or-later
#
# One derivation for two consumers: flake.nix passes `src = self` so a checkout
# builds its own tree, and nixpkgs uses the fetchFromGitHub default.
{
  lib,
  rustPlatform,
  fetchFromGitHub,
  nix-update-script,
  pkg-config,
  libidn2,
  libxcrypt,
  openssl,
  version ? "0.3.1",
  # Named `source` on purpose: `callPackage` would otherwise fill an argument
  # called `src` from nixpkgs' renamed `pkgs.src` package.
  source ? fetchFromGitHub {
    owner = "rmoriz";
    repo = "whois";
    tag = "v${version}";
    hash = "sha256-uv1BsZ2LV0+dznFmzzsYzlrCMmJqoe4jTRqk4ZOOhxo=";
  },
}:

rustPlatform.buildRustPackage {
  pname = "whois-rmoriz";

  inherit version;
  src = source;

  useFetchCargoVendor = true;
  cargoHash = "sha256-EsT/jgssLG16dYrFMQKGiyQTY4yO3DD2iAMltsOcECI=";

  strictDeps = true;

  nativeBuildInputs = [ pkg-config ];

  # build.rs probes libidn2 and libxcrypt through pkg-config. A silent miss
  # would drop IDN support or the yescrypt/scrypt mkpasswd methods instead of
  # failing the build, so both libraries stay explicit build inputs.
  #
  # nixpkgs builds libxcrypt with enableHashes = "strong", which leaves out
  # md5crypt and descrypt. Debian's libxcrypt has them, and mkpasswd offers
  # every method its libxcrypt supports, so the full set is part of matching
  # the C client's behaviour.
  buildInputs = [
    libidn2
    (libxcrypt.override { enableHashes = "all"; })
    openssl
  ];

  # Like the Debian and Alpine packages the port installs next to the C
  # implementation, so binaries, manual pages and completions carry -rmoriz.
  postInstall = ''
    mv $out/bin/whois $out/bin/whois-rmoriz
    mv $out/bin/mkpasswd $out/bin/mkpasswd-rmoriz

    install -d $out/share/man/man1 $out/share/man/man5
    sed -e '1s/^\.TH "WHOIS"/.TH "WHOIS-RMORIZ"/' \
        -e '3s/^whois \\- /whois-rmoriz \\- /' \
        -e 's/^\.B whois$/.B whois-rmoriz/' \
        -e 's/^\.B whois \\-\\-/.B whois-rmoriz \\-\\-/' \
        -e 's/^\.IR whois\.conf (5)\.$/.IR whois-rmoriz.conf (5)./' \
        man/whois.1 > $out/share/man/man1/whois-rmoriz.1
    sed -e '1s/^\.TH MKPASSWD /.TH MKPASSWD-RMORIZ /' \
        -e '3s/^mkpasswd \\- /mkpasswd-rmoriz \\- /' \
        -e 's/^\.B mkpasswd$/.B mkpasswd-rmoriz/' \
        man/mkpasswd.1 > $out/share/man/man1/mkpasswd-rmoriz.1
    sed -e '1s/^\.TH "WHOIS.CONF"/.TH "WHOIS-RMORIZ.CONF"/' \
        -e '4s/^whois\.conf \\- /whois-rmoriz.conf \\- /' \
        man/whois.conf.5 > $out/share/man/man5/whois-rmoriz.conf.5

    install -d $out/share/bash-completion/completions
    sed 's/^} && complete -F _whois whois$/} \&\& complete -F _whois whois-rmoriz/' \
      completions/whois.bash > $out/share/bash-completion/completions/whois-rmoriz
    sed 's/^} && complete -F _mkpasswd mkpasswd$/} \&\& complete -F _mkpasswd mkpasswd-rmoriz/' \
      completions/mkpasswd.bash > $out/share/bash-completion/completions/mkpasswd-rmoriz

    install -Dm644 README.md $out/share/doc/whois-rmoriz/README.md
  '';

  passthru.updateScript = nix-update-script { };

  meta = {
    description = "Behaviour-compatible WHOIS client and mkpasswd (Rust port of Debian's whois)";
    homepage = "https://github.com/rmoriz/whois";
    changelog = "https://github.com/rmoriz/whois/releases/tag/v${version}";
    license = lib.licenses.gpl2Plus;
    mainProgram = "whois-rmoriz";
    platforms = lib.platforms.unix;
  };
}

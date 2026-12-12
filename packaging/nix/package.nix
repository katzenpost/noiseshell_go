{ lib, buildGoModule, installShellFiles, version ? "dev" }:

buildGoModule {
  pname = "noiseshell";
  inherit version;
  src = lib.cleanSource ../..;

  # Update when go.sum changes: the nix job fails and prints the new value.
  vendorHash = "sha256-cMaHqCQFz8MCkNoYpHiCnQ/t72DHrw7QKMt02PVPtm0=";

  subPackages = [ "cmd/noisesh" "cmd/noiseshd" "cmd/noisesh-agent" "cmd/noisesh-keygen" ];
  # hpqc's CTIDH legs are cgo; portable C, not -march=native.
  env = { CGO_ENABLED = "1"; HIGHCTIDH_PORTABLE = "1"; };
  ldflags = [
    "-X github.com/katzenpost/noiseshell_go/internal/version.Version=${version}"
    "-X github.com/katzenpost/noiseshell_go/config.SystemConfigDir=/etc/noisesh"
  ];
  # The e2e tests start servers and need a network; run them upstream.
  doCheck = false;

  nativeBuildInputs = [ installShellFiles ];
  postInstall = ''
    installShellCompletion --bash completions/bash/*
    installShellCompletion --zsh completions/zsh/*
    installShellCompletion --fish completions/fish/*
    install -Dm755 packaging/linux/noiseshd-firstrun $out/libexec/noiseshell/noiseshd-firstrun
    install -Dm644 packaging/linux/noiseshd.toml.sample $out/share/noiseshell/noiseshd.toml.sample
  '';

  meta = {
    description = "Remote shell and file transfer over Noise and post-quantum Noise";
    homepage = "https://github.com/katzenpost/noiseshell_go";
    license = lib.licenses.agpl3Only;
    platforms = lib.platforms.linux;
    mainProgram = "noisesh";
  };
}

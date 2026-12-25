{ lib, stdenvNoCC, fetchurl }:
# OpenAI v0.0.3, source 1c0fb6c8e8ef9031a2c861e62af5f9e66cee39cb.
stdenvNoCC.mkDerivation rec {
  pname = "openai-symphony";
  version = "0.0.3";
  src = fetchurl {
    url = "https://github.com/openai/symphony/releases/download/v${version}/symphony-v${version}-linux_x86_64";
    hash = "sha256-6jWgSlSm03wMr+PxldqHHkdhSowFdluQ27TKwy4UNe4=";
  };
  dontUnpack = true;
  # Burrito includes an archive after the executable. Preserve the release bytes.
  dontStrip = true;
  dontPatchELF = true;
  installPhase = ''
    runHook preInstall
    install -Dm755 "$src" "$out/bin/symphony"
    runHook postInstall
  '';
  meta = {
    homepage = "https://github.com/openai/symphony";
    description = "Issue tracker orchestration for Codex";
    mainProgram = "symphony";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
  };
}

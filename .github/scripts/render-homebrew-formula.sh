#!/bin/sh
# Prints the Homebrew formula for one Raijin release (Formula/raijin.rb in bitbytelabio/homebrew-tap).
# The release job runs it after publishing; the shas are the first field of each
# `raijin-<version>.jar.sha256` and `raijin-cli-<version>-<target>.tar.gz.sha256`:
#
#   .github/scripts/render-homebrew-formula.sh <version> <sha-jar> <sha-macos-arm64> <sha-linux-arm64> <sha-linux-x86_64>
#
# The binary and raijin.jar share libexec (bin/raijin is a symlink): the CLI canonicalizes its own
# path and loads the jar beside it. URLs spell out the version: Homebrew scans the formula's
# version from them (`brew audit --strict` rejects a redundant `version` line).
set -eu

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <version> <sha-jar> <sha-macos-arm64> <sha-linux-arm64> <sha-linux-x86_64>" >&2
  exit 2
fi

sed -e "s/@VERSION@/$1/g" -e "s/@SHA_JAR@/$2/" -e "s/@SHA_MACOS_ARM@/$3/" \
  -e "s/@SHA_LINUX_ARM@/$4/" -e "s/@SHA_LINUX_INTEL@/$5/" <<'EOF'
class Raijin < Formula
  desc "MCP server and CLI that let AI agents drive Burp Suite"
  homepage "https://github.com/bitbytelabio/raijin"
  license "AGPL-3.0-only"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    depends_on arch: :arm64
    on_arm do
      url "https://github.com/bitbytelabio/raijin/releases/download/v@VERSION@/raijin-cli-@VERSION@-aarch64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_ARM@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/bitbytelabio/raijin/releases/download/v@VERSION@/raijin-cli-@VERSION@-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_ARM@"
    end
    on_intel do
      url "https://github.com/bitbytelabio/raijin/releases/download/v@VERSION@/raijin-cli-@VERSION@-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_INTEL@"
    end
  end

  resource "jar" do
    url "https://github.com/bitbytelabio/raijin/releases/download/v@VERSION@/raijin-@VERSION@.jar"
    sha256 "@SHA_JAR@"
  end

  def install
    libexec.install "raijin"
    resource("jar").stage { libexec.install "raijin-#{version}.jar" => "raijin.jar" }
    bin.install_symlink libexec/"raijin"
  end

  def caveats
    <<~EOS
      Raijin runs inside Burp Suite 2026.2 or newer (Java 25+):
        brew install --cask burp-suite

      `raijin up` loads the extension itself. To add it in Burp by hand
      (Extensions > Installed > Add > Java), select:
        #{opt_libexec}/raijin.jar

      Upgrade with `brew upgrade raijin`, not `raijin update`.
    EOS
  end

  test do
    assert_equal "raijin #{version}", shell_output("#{bin}/raijin --version").strip
    assert_path_exists libexec/"raijin.jar"
  end
end
EOF

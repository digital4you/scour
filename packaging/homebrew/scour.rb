# Homebrew Formula template for `digital4you/homebrew-tap` (Formula/scour.rb)
# Update version & sha256 hashes from SHA256SUMS.txt after publishing a GitHub Release.
class Scour < Formula
  desc "Fast, low-memory, drop-in ClamAV (clamd) alternative and malware/CDR/ICAP engine in pure Rust"
  homepage "https://digital4you.github.io/scour/"
  version "0.9.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/digital4you/scour/releases/download/v#{version}/scour-#{version}-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/digital4you/scour/releases/download/v#{version}/scour-#{version}-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "scour"
    doc.install "README.md", "clamav-alternative.md"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/scour --version")
  end
end

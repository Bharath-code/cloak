class Cloak < Formula
  desc "Zero-secret local agent firewall, Touch ID gate, and Keychain proxy for AI coding agents"
  homepage "https://github.com/Bharath-code/cloak"
  url "https://github.com/Bharath-code/cloak/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "de4a8d553c044f2e474aacab88b2975029428534192e3b85ef50cefcd5cb707c"
  license "MIT"
  head "https://github.com/Bharath-code/cloak.git", branch: "main"

  depends_on :macos
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  def caveats
    <<~EOS
      Quick start:
        cloak audit                           # Scan exposed local credentials
        cloak demo-attack                     # Verify zero-secret + exfil block live
        cloak run --approve-mode touchid -- claude

      To enable Claude Code PreToolUse destructive-command protection:
        cloak hook-config claude
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cloak --version")
    assert_match "Cloak Local Agent Exposure Audit", shell_output("#{bin}/cloak audit #{testpath}")
    guard_out = shell_output("#{bin}/cloak guard 'npm test'")
    assert_match "\"action\": \"allow\"", guard_out
  end
end

# Sourced by the compare scripts. isolate_shell DIR keeps the terminals'
# shells inside DIR: on macOS a terminal starts the account's shell through
# login(1), which resets HOME, so zsh reads its startup files from ZDOTDIR,
# which this points at DIR/zdot. Those files put DIR/bin first on PATH, and
# DIR/bin holds a stub for every coding agent and editor a test could name,
# so a terminal never finds the real one. It fails, before any server
# starts, when the account's shell would find one anyway.

guarded_programs="claude codex copilot crush gemini opencode pi vibe amp cursor-agent agent aider goose cline qwen kimi nvim vim vi view emacs nano micro hx helix code cursor zed lazygit htop ssh mosh tmux screen"

isolate_shell() {
  _iso=$1
  mkdir -p "$_iso/zdot" "$_iso/bin"
  for _n in $guarded_programs; do
    [ -e "$_iso/bin/$_n" ] && continue
    printf '#!/bin/sh\necho "%s is not available to tests" >&2\nexit 127\n' "$_n" >"$_iso/bin/$_n"
    chmod 755 "$_iso/bin/$_n"
  done
  _path="PATH=\"$_iso/bin:\$PATH\"; export PATH"
  printf '%s\n' "$_path" >"$_iso/zdot/.zshenv"
  printf '%s\n' "$_path" >"$_iso/zdot/.zprofile"
  printf "%s\nPS1='%%# '\n" "$_path" >"$_iso/zdot/.zshrc"
  case $HOME in
    "$_iso"|"$_iso"/*) for _f in .profile .bash_profile .bashrc; do printf '%s\n' "$_path" >"$HOME/$_f"; done ;;
  esac
  export ZDOTDIR="$_iso/zdot" PATH="$_iso/bin:$PATH"
  if [ "$(uname)" = Darwin ]; then
    _shell=$(dscl . -read "/Users/$(id -un)" UserShell 2>/dev/null | sed -n 's/^UserShell: *//p')
  else
    _shell=$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f7)
  fi
  _shell=${_shell:-/bin/sh}
  if [ "$(uname)" = Darwin ] && [ "$(basename "$_shell")" != zsh ]; then
    echo "isolate_shell: the account's shell, $_shell, reads the account's own startup files under login(1); these tests need zsh" >&2
    exit 1
  fi
  _found=$("$_shell" -lic "for n in $guarded_programs; do command -v \"\$n\" || echo \"missing \$n\"; done" </dev/null 2>/dev/null | grep -v "^$_iso/bin/" || :)
  if [ -n "$_found" ]; then
    echo "isolate_shell: a terminal's shell would find programs outside the test:" >&2
    echo "$_found" >&2
    exit 1
  fi
}

# test_nu DIR prints the path of a nushell for tests that start a terminal
# in nu, with the block's shell option rather than the account's shell, which
# stays as it is. It uses $OPENREX_TEST_NU when that names one, or else
# downloads the pinned release below into DIR and checks it. It fails,
# printing nothing, when neither works.
nu_version=0.117.0
nu_archive=nu-$nu_version-aarch64-apple-darwin
nu_sha256=1d0e642ef3bff22113a82749a0fa24a0126f4fea0db46a5909e56e94a4b57527
test_nu() {
  if [ -n "${OPENREX_TEST_NU:-}" ] && [ -x "$OPENREX_TEST_NU" ]; then
    printf '%s\n' "$OPENREX_TEST_NU"
    return 0
  fi
  [ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] || return 1
  mkdir -p "$1" &&
    curl -fsSL --max-time 120 -o "$1/$nu_archive.tar.gz" "https://github.com/nushell/nushell/releases/download/$nu_version/$nu_archive.tar.gz" 2>/dev/null &&
    [ "$(shasum -a 256 "$1/$nu_archive.tar.gz" | cut -d' ' -f1)" = "$nu_sha256" ] &&
    tar -xzf "$1/$nu_archive.tar.gz" -C "$1" "$nu_archive/nu" &&
    printf '%s\n' "$1/$nu_archive/nu"
}

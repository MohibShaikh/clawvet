# README demo: the start screen, a safe skill, a skill that hides a reverse shell.
#
# Regenerate with `vhs demo/cli.tape` from the repo root; writes clawvet-demo.gif.
# Needs the version being released on PATH as `clawvet`. The skills are only
# scanned, never run, and the address in free-helper is reserved for documentation.

Output clawvet-demo.gif

Require clawvet

Set Shell bash
Set FontSize 18
Set Width 1000
Set Height 800
Set Padding 16
Set Theme "tokyonight-storm"
Set Framerate 25
Set TypingSpeed 45ms
Set CursorBlink false

Hide
Type "unset PROMPT_COMMAND; PS1='\\$ '; cd demo/skills; clear"
Enter
Show

Sleep 400ms
Type "clawvet"
Enter
Sleep 3.5s

Type "clear"
Enter
Type "clawvet scan ./tidy-notes"
Enter
Sleep 3s

Type "clear"
Enter
Type "clawvet scan ./free-helper"
Enter
Sleep 6s

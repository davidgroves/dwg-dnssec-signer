# `completion`

Install bash/zsh completions for all shipped programs.

## Synopsis

```text
dwg-dnssec-signer completion
```

## Description

Detects bash vs zsh from `$SHELL`, writes clap completion scripts under
`~/.local/share/…`, and ensures `~/.bashrc` / `~/.zshrc` loads them
idempotently. Covers offline, inline, and parent-agent binaries. See
[Native install](../../install/native.md#shell-completions).

## Options

{{#include ../generated/cli/offline-completion.md}}

## Examples

```bash
dwg-dnssec-signer completion
```

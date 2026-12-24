# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# コマンドの言葉。t "日本語" "English" の形で、両方を並べて書く。
# 決め方: BD_LANG → ログイン中の言語の設定 → PVE のデータセンターの言語 → 英語
if [ -z "${BD_LANG:-}" ]; then
  case ${LC_ALL:-${LC_MESSAGES:-${LANG:-}}} in
    ja*) BD_LANG=ja;;
    *) if grep -qE '^language: *ja' /etc/pve/datacenter.cfg 2>/dev/null; then BD_LANG=ja; else BD_LANG=en; fi;;
  esac
fi
export BD_LANG
t() { if [ "$BD_LANG" = ja ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }

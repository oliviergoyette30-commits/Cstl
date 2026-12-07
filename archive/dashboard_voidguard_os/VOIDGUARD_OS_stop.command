#!/bin/bash
# VOIDGUARD_OS_stop.command -- arrete le serveur Rust VOIDGUARD et le dashboard Python
# demarres par VOIDGUARD_OS.app (2026-09-07). Double-clic dans le Finder (ou
# `bash VOIDGUARD_OS_stop.command` en terminal).
#
# Historique : la premiere version tuait le PID enregistre par VOIDGUARD_OS.app
# (capture via `$!` sur un `nohup cargo run --release &`) -- ce PID est
# celui du wrapper cargo, pas du vrai binaire `voidguard_parser` qu'il lance en
# enfant. Le tuer laissait le vrai serveur tourner, orphelin, invisible.
# Trouve et corrige en verifiant reellement les process apres coup (`ps
# aux` montrait toujours `target/release/voidguard_parser` actif apres "arret").
# Methode corrigee : chercher par le nom du VRAI binaire/script (pkill -f),
# pas par un PID capture au demarrage.

set -u

kill_by_pattern() {
    local pattern="$1" label="$2"
    local pids
    pids="$(pgrep -f "$pattern" 2>/dev/null || true)"
    if [ -n "$pids" ]; then
        echo "Arret de $label (pattern: $pattern) -- pid(s): $pids"
        pkill -f "$pattern" 2>/dev/null || true
    else
        echo "$label : rien a arreter (aucun process ne correspond a: $pattern)"
    fi
}

# Le vrai binaire compile -- c'est LUI qui ecoute reellement sur le port
# 5050, pas le process `cargo run` qui l'a lance (celui-ci se termine tout
# seul une fois son enfant tue).
kill_by_pattern "target/release/voidguard_parser" "serveur VOIDGUARD (binaire)"
kill_by_pattern "cargo run --release" "serveur VOIDGUARD (wrapper cargo, si encore present)"
kill_by_pattern "dashboard/server.py" "dashboard Python"

echo "Termine."

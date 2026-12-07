#!/usr/bin/env python3
"""
amthe_cli.py -- la commande unique `amthe` (2026-11-27) : AMTHE cle en main.

  amthe init                      config (amthe.json), cle de l'auteur, politique d'exemple
  amthe serve                     demarre le serveur avec cette config
  amthe status                    serveur joignable ? cle publique, auteur, tableau de bord
  amthe policy apply policy.amthe  publie la politique (signee, avec recu verifie)
  amthe policy simulate policy.amthe  ce qu'elle changerait, sans la publier
  amthe policy show <agent>       politique effective d'un agent (cle locale requise)
  amthe agent add <nom>           cree la cle d'un agent et l'enregistre
  amthe check <agent> <action> [--amount N]   que deciderait le serveur ?
  amthe stop [all|agent:X|action:Y] [--off]    arret d'urgence (auteur)
  amthe revoke <agent>            revoque la cle d'un agent (auteur)
  amthe tree encode|decode|validate|guide   arbre indente <-> JSON, sans serveur
  amthe config sign conf.yaml     configuration du serveur, signee par le proprietaire
  amthe config show               la configuration signee en vigueur
  amthe doctor [--gate-config gate.json] [--data DIR] [--upstream URL]
                                 l'agent peut-il contourner la garde ? (a lancer sous son identite)

Les commandes existantes restent disponibles sous `amthe <nom>` : demo,
approve, gate, mcp-proxy, mcp-server, mcp-remote, a2a-proxy, witness, deliberate.

Configuration, par ordre de priorite : options, variables d'environnement
(AMTHE_OWNER, AMTHE_HOST, AMTHE_PORT, AMTHE_DATA, AMTHE_SERVER_PUBLIC_KEY), puis
`amthe.json` dans le dossier courant (ou AMTHE_CONFIG), puis les valeurs par
defaut. Le serveur ecrit sa base, sa cle et son audit dans `data` (par
defaut `./amthe-data`).

Une politique est un fichier en AMTHE compact (une regle par ligne, comme
`agent_support MAY refund_order <=100`), un fichier YAML (`amthe.yaml` :
`roles:`, `facts:`, `rules:`, et `tools:` pour le proxy MCP), ou un fichier
JSON (la meme structure, ou une liste de relations). Rien n'est devine : une ligne illisible arrete la commande.

Une cle d'agent ne se cree que par `amthe agent add` : `check` et
`policy show` refusent un agent sans cle locale, pour ne pas enregistrer
par erreur un nom qu'un vrai agent utilisera avec une autre cle.
"""
import argparse
import contextlib
import io
import json
import os
import socket
import sys
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))

# `action_default` (2026-12-02, revue d'attaque) : une action sans regle est
# REFUSEE par `amthe serve` et `amthe cloud` (AMTHE_ACTION_DEFAULT=deny). Avant,
# tout ce qui n'etait pas interdit etait permis : une nouvelle action
# dangereuse passait tant que personne ne l'avait interdite. "allow" reste
# possible, explicitement.
DEFAULTS = {"owner": "owner_ops", "host": "127.0.0.1", "port": 5050, "data": "amthe-data",
            "approvers": "", "approval_actions": "", "action_default": "deny"}
ENV = {"owner": "AMTHE_OWNER", "host": "AMTHE_HOST", "port": "AMTHE_PORT", "data": "AMTHE_DATA",
       "approvers": "AMTHE_APPROVERS", "approval_actions": "AMTHE_APPROVAL_ACTIONS",
       "action_default": "AMTHE_ACTION_DEFAULT"}

EXAMPLE_POLICY = """\
# Politique AMTHE en compact : une regle par ligne, `#` pour un commentaire.
#   <agent> MAY|MUST|MUST_NOT <action> [<=montant | >montant] [if:fait | unless:fait] ["raison"]
# Publiez-la avec :  amthe policy apply policy.amthe
agent_support MAY refund_order <=100
agent_support MUST_NOT refund_order >100 "above 100: a human decides"
agent_support MUST_NOT wipe_db "production data"
"""

PASSTHROUGH = {
    "demo": ("amthe_demo", "main"), "approve": ("amthe_approve", "cli"), "gate": ("amthe_gate", "main"),
    "mcp-proxy": ("amthe_mcp_proxy", "cli"), "mcp-server": ("amthe_mcp_server", "cli"),
    "mcp-remote": ("amthe_mcp_remote", "cli"),
    "a2a-proxy": ("amthe_a2a", "main"), "witness": ("amthe_witness", "main"),
    "deliberate": ("amthe_deliberation", "cli"),
}


class CliError(Exception):
    pass


# ------------------------------------------------------------------ config
def config_path():
    return Path(os.environ.get("AMTHE_CONFIG", "amthe.json"))


def load_config(args=None):
    cfg = dict(DEFAULTS)
    p = config_path()
    if p.is_file():
        try:
            cfg.update(json.loads(p.read_text()))
        except ValueError as e:
            raise CliError(f"{p} illisible : {e}") from None
    for k, var in ENV.items():
        if os.environ.get(var):
            cfg[k] = os.environ[var]
    for k in ("owner", "host", "port", "data"):
        v = getattr(args, k, None) if args is not None else None
        if v not in (None, ""):
            cfg[k] = v
    cfg["port"] = int(cfg["port"])
    return cfg


def server_key(cfg, explicit=None):
    """Cle publique du serveur : option, AMTHE_SERVER_PUBLIC_KEY, ou le fichier
    que le serveur ecrit dans son dossier de donnees."""
    key = explicit or os.environ.get("AMTHE_SERVER_PUBLIC_KEY")
    if not key:
        f = Path(cfg["data"]) / "amthe_adn.db.server_key.pub"
        if not f.is_file():
            raise CliError(f"cle publique du serveur introuvable ({f}). Le serveur a-t-il demarre "
                           "dans ce dossier ? Sinon : --server-key ou AMTHE_SERVER_PUBLIC_KEY.")
        key = str(f)
    if Path(key).is_file():
        key = Path(key).read_text().strip()
    return key


def reachable(cfg):
    try:
        socket.create_connection((cfg["host"], cfg["port"]), timeout=1).close()
        return True
    except OSError:
        return False


def need_server(cfg):
    if not reachable(cfg):
        raise CliError(f"serveur AMTHE injoignable sur {cfg['host']}:{cfg['port']}. Demarrez-le : amthe serve")


def key_file(name):
    return Path.home() / ".amthe" / f"agent_{name}.key"


def agent(cfg, name, create=False):
    """Un AmtheAgent. Sans `create`, refuse un nom sans cle locale."""
    if not create and not key_file(name).is_file():
        raise CliError(f"pas de cle locale pour {name!r} ({key_file(name)}). Creez-la d'abord : amthe agent add {name}")
    import amthe_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        return m.AmtheAgent(name, "none", host=cfg["host"], port=cfg["port"])


def registered(a):
    with contextlib.redirect_stdout(io.StringIO()):
        ok = a.register()
    if not ok:
        raise CliError(f"enregistrement refuse pour {a.name!r} (cle differente deja enregistree, ou cle revoquee)")
    return a


# ------------------------------------------------------------------ politique
RULE_ATTRS = {"amount_above", "amount_at_most", "total_above", "total_at_most", "total_window_secs",
              "if_fact", "unless_fact", "valid_from", "valid_until", "priority", "reason"}
MODALITIES = {"may": "MAY", "must": "MUST", "must_not": "MUST_NOT"}


def _scalar(where, v):
    import datetime
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, datetime.datetime):
        return v.isoformat()
    if isinstance(v, (datetime.date, int, float, str)):
        return str(v)
    raise CliError(f"{where} : valeur simple attendue, pas {type(v).__name__}")


def policy_from_doc(doc, where="politique"):
    """Un document YAML ou JSON (`roles:`, `facts:`, `rules:` ; `tools:` est
    pour le proxy et ignore ici) -> relations. Une cle inconnue arrete tout."""
    if not isinstance(doc, dict):
        raise CliError(f"{where} : un objet avec rules:, roles:, facts: est attendu")
    unknown = set(doc) - {"rules", "roles", "facts", "tools", "tools_default"}
    if unknown:
        raise CliError(f"{where} : section inconnue {sorted(unknown)}")
    rels = []
    roles = doc.get("roles") or {}
    if not isinstance(roles, dict):
        raise CliError(f"{where} : roles: attend agent: [roles]")
    for agent, names in roles.items():
        for r in ([names] if isinstance(names, str) else names or []):
            rels.append({"type": "POSSESSES", "subject": str(agent), "object": f"role:{_scalar(where, r)}"})
    facts = doc.get("facts") or {}
    if not isinstance(facts, dict):
        raise CliError(f"{where} : facts: attend fait: true|false")
    for fact, v in facts.items():
        if not isinstance(v, bool):
            raise CliError(f"{where} : le fait {fact} vaut true ou false")
        rels.append({"type": "STATE", "subject": str(fact), "object": _scalar(where, v)})
    rules = doc.get("rules") or []
    if not isinstance(rules, list):
        raise CliError(f"{where} : rules: attend une liste")
    for i, r in enumerate(rules, 1):
        w = f"{where} : regle {i}"
        if not isinstance(r, dict):
            raise CliError(f"{w} : un objet est attendu")
        who = [k for k in ("agent", "role") if k in r]
        mods = [k for k in MODALITIES if k in r]
        if len(who) != 1:
            raise CliError(f"{w} : il faut agent: ou role: (un seul)")
        if len(mods) != 1:
            raise CliError(f"{w} : il faut may:, must: ou must_not: (un seul)")
        extra = set(r) - {who[0], mods[0]} - RULE_ATTRS
        if extra:
            raise CliError(f"{w} : cle inconnue {sorted(extra)} (connues : {sorted(RULE_ATTRS)})")
        subject = _scalar(w, r[who[0]])
        rel = {"type": "PERFORM", "subject": subject if who[0] == "agent" else f"role:{subject}",
               "object": _scalar(w, r[mods[0]]), "modality": MODALITIES[mods[0]]}
        for k in sorted(RULE_ATTRS & set(r)):
            rel[k] = _scalar(w, r[k])
        rels.append(rel)
    if not rels:
        raise CliError(f"{where} : aucune regle")
    return rels


def read_policy(path):
    """Un fichier, ou `-` pour l'entree standard (docker compose exec -T)."""
    text = sys.stdin.read() if path == "-" else Path(path).read_text()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise CliError(f"{path} : PyYAML manque (pip install pyyaml, ou pip install 'amthego[yaml]')") from None
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise CliError(f"{path} : YAML illisible : {e}") from None
        return policy_from_doc(doc, path)
    if text.lstrip().startswith("{"):
        try:
            return policy_from_doc(json.loads(text), path)
        except ValueError as e:
            raise CliError(f"{path} : JSON illisible : {e}") from None
    if path.endswith(".json") or text.lstrip().startswith("["):
        try:
            rels = json.loads(text)
        except ValueError as e:
            raise CliError(f"{path} : JSON illisible : {e}") from None
        if not isinstance(rels, list) or not all(isinstance(r, dict) for r in rels):
            raise CliError(f"{path} : une liste de relations JSON est attendue")
        return [{k: str(v) for k, v in r.items()} for r in rels]
    import amthe_compact
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    try:
        return amthe_compact.decode("\n".join(lines))
    except amthe_compact.CompactError as e:
        raise CliError(f"{path} : {e}") from None


# ------------------------------------------------------------------ commandes
def cmd_init(args):
    cfg = load_config(args)
    p = config_path()
    if p.exists():
        print(f"{p} existe deja : rien n'est remplace.")
    else:
        p.write_text(json.dumps({k: cfg[k] for k in DEFAULTS}, indent=2) + "\n")
        print(f"cree {p} (auteur de la politique : {cfg['owner']}, port {cfg['port']}, donnees ./{cfg['data']})")
    pol = Path("policy.amthe")
    if pol.exists():
        print(f"{pol} existe deja : rien n'est remplace.")
    else:
        pol.write_text(EXAMPLE_POLICY)
        print(f"cree {pol} (politique d'exemple, a adapter)")
    had_key = key_file(cfg["owner"]).is_file()
    agent(cfg, cfg["owner"], create=True)
    print(f"cle de {cfg['owner']} : {key_file(cfg['owner'])}" + (" (existante)" if had_key else " (creee)"))
    print("\nEnsuite :\n  amthe serve                     # dans un autre terminal\n"
          "  amthe policy apply policy.amthe\n  amthe agent add agent_support\n"
          "  amthe check agent_support refund_order --amount 80\n  amthe status")
    return 0


def find_binary(explicit=None):
    import amthe_demo
    try:
        return amthe_demo.find_binary(explicit)
    except SystemExit as e:
        raise CliError(str(e)) from None


# ------------------------------------------------------------------ configuration signee
# Configuration du serveur signee par son proprietaire (2026-12-02), lue par
# src/server/signed_config.rs. Memes noms de reglages que la-bas.
CONFIG_KEYS = {
    "action_default", "policy_authors", "approvers", "approval_actions", "approval_ttl_secs", "governed_actions",
    "anomaly_max_per_min", "authz_ttl_secs", "require_signatures", "bind_host", "allow_plaintext", "tls_auto",
    "tls_require_mutual_auth", "oidc_issuer", "oidc_audience", "oidc_jwks_url", "oidc_bind_key",
    "spiffe_trust_domain", "spiffe_required", "spiffe_path_prefix", "federation_peers", "server_name",
    "witness_url", "vault_addr", "vault_transit_key", "vault_transit_mount", "vault_key_version",
}


def config_files(cfg):
    data = Path(cfg["data"]).resolve()
    return data / "amthe_adn.db.config.amthe", data / "amthe_adn.db.config_owner.pub"


def _read_signed_config(path):
    """(meta, intent, relations) du fichier de configuration signee, lu ligne par
    ligne. Lecture seule, pour `show` et la sequence : c'est le serveur qui
    verifie la signature."""
    import re
    blocks = {"META": {}, "INTENT_PAYLOAD": {}}
    rels = []
    for line in path.read_text().splitlines():
        name, sep, body = line.partition(" [")
        if not sep or name not in ("META", "INTENT_PAYLOAD", "RELATION"):
            continue
        fields = {}
        for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\]]*))', body.rstrip("]")):
            fields[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3).strip()
        if name == "RELATION":
            rels.append(fields)
        else:
            blocks[name].update(fields)
    return blocks["META"], blocks["INTENT_PAYLOAD"], rels


def cmd_config_sign(args):
    """Signe la configuration du serveur avec la cle du proprietaire."""
    cfg = load_config(args)
    doc = _read_doc(args.file)
    if not isinstance(doc, dict) or not doc:
        raise CliError("configuration : un objet {reglage: valeur} attendu")
    unknown = sorted(set(doc) - CONFIG_KEYS)
    if unknown:
        raise CliError(f"reglage(s) inconnu(s) : {', '.join(unknown)} (connus : {', '.join(sorted(CONFIG_KEYS))})")
    owner = cfg["owner"]
    if not key_file(owner).is_file():
        raise CliError(f"pas de cle locale pour le proprietaire {owner!r} ({key_file(owner)}) : amthe init")
    a = agent(cfg, owner)
    conf_path, pin_path = config_files(cfg)
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    if pin_path.is_file() and pin_path.read_text().strip().lower() != a.pub_key.lower():
        raise CliError(f"{pin_path} epingle une autre cle que celle de {owner} : la configuration ne pourrait pas etre verifiee")
    seq = 1
    if conf_path.is_file():
        _, intent, _ = _read_signed_config(conf_path)
        seq = int(intent.get("config_seq", 0)) + 1
    value = lambda v: ("true" if v else "false") if isinstance(v, bool) else str(v)  # noqa: E731
    relations = [{"type": "CONFIG", "subject": k, "object": value(v)} for k, v in sorted(doc.items())]
    import amthe_llm_agent as m
    meta = {"encoder": m.ENCODER, "produced_by": m.ENCODER, "public_key": a.pub_key}
    intent = {"purpose": "server_config", "sender": owner, "receiver": "server", "config_seq": str(seq)}
    m.check_wire_values(intent, relations)
    signature = m.sign_intent(a.priv_bytes, a.pub_key, version="v5.0.0", mode="A", meta=meta, intent=intent,
                              relations=relations)
    text = a.client.build_payload(encoder=m.ENCODER, produced_by=m.ENCODER, purpose="server_config", sender=owner,
                                  receiver="server", relations=relations, extra_meta={"public_key": a.pub_key},
                                  extra_intent={"config_seq": str(seq), "signature": signature})
    tmp = conf_path.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(conf_path)
    if not pin_path.is_file():
        pin_path.write_text(a.pub_key.lower() + "\n")
        print(f"cle du proprietaire epinglee : {pin_path}")
    print(f"configuration signee : {conf_path} (config_seq={seq}, {len(relations)} reglage(s)).")
    print("Redemarrez le serveur pour l'appliquer ; sans la cle de "
          f"{owner}, personne ne peut la changer.")
    return 0


def cmd_config_show(args):
    cfg = load_config(args)
    conf_path, pin_path = config_files(cfg)
    if not conf_path.is_file():
        raise CliError(f"pas de configuration signee ({conf_path}) : amthe config sign <fichier>")
    meta, intent, rels = _read_signed_config(conf_path)
    pinned = pin_path.read_text().strip().lower() if pin_path.is_file() else None
    print(f"configuration    {conf_path}")
    print(f"signee par       {intent.get('sender')} ({meta.get('public_key', '')[:16]}...)")
    print(f"cle epinglee     {'oui, la meme' if pinned == meta.get('public_key', '').lower() else 'NON CONCORDANTE' if pinned else 'aucune'}")
    print(f"config_seq       {intent.get('config_seq')}")
    for r in rels:
        print(f"  {r.get('subject'):26} {r.get('object')}")
    print("La signature est verifiee par le serveur au demarrage.")
    return 0


def _read_doc(path):
    text = Path(path).read_text()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise CliError("PyYAML requis pour un fichier YAML : pip install 'amthego[yaml]'") from None
        return yaml.safe_load(text)
    return json.loads(text)


def cmd_serve(args):
    cfg = load_config(args)
    binary = find_binary(args.binary)
    data = Path(cfg["data"]).resolve()
    data.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["AMTHE_PORT"] = str(cfg["port"])
    if config_files(cfg)[0].is_file():
        # Configuration signee : le serveur prend ses reglages de securite
        # d'elle seule, et refuse de les trouver dans l'environnement.
        print(f"serveur AMTHE : {binary}\n  donnees  {data}\n  port     {cfg['port']}\n"
              "  reglages configuration signee (amthe config show)", flush=True)
        os.chdir(data)
        os.execve(str(binary), [str(binary)], env)
    env.setdefault("AMTHE_POLICY_AUTHORS", cfg["owner"])
    env["AMTHE_ACTION_DEFAULT"] = cfg["action_default"]
    # Agent manipule (2026-12-02) : au-dela de 60 demandes d'action par minute,
    # l'agent est arrete automatiquement, jusqu'a ce qu'un auteur leve l'arret.
    env.setdefault("AMTHE_ANOMALY_MAX_PER_MIN", str(cfg.get("anomaly_max_per_min", 60)))
    if cfg.get("approvers"):
        env.setdefault("AMTHE_APPROVERS", cfg["approvers"])
    if cfg.get("approval_actions"):
        env.setdefault("AMTHE_APPROVAL_ACTIONS", cfg["approval_actions"])
    print(f"serveur AMTHE : {binary}\n  donnees  {data}\n  port     {cfg['port']}\n"
          f"  auteurs  {env['AMTHE_POLICY_AUTHORS']}\n  sans regle  {env['AMTHE_ACTION_DEFAULT']}\n  tableau  http://127.0.0.1:{env.get('AMTHE_REST_PORT', '8000')}/v1/dashboard#token=<jeton : {data}/amthe_adn.db.rest_token>",
          flush=True)
    os.chdir(data)
    os.execve(str(binary), [str(binary)], env)


LEGACY_ENV_PREFIX = "CSTL_"
LEGACY_WINS = ("AMTHE_MCP_TOKEN",)


def legacy_env(environ=None):
    """Un service deja deploye (Render...) garde les variables d'avant le
    renommage du 2026-12-07 (CSTL_MCP_TOKEN...). Chacune sert de valeur a
    AMTHE_<meme nom> quand celle-ci manque, pour que le connecteur redemarre
    avec le meme jeton, donc la meme adresse dans claude.ai. Une variable AMTHE_
    presente gagne, sauf le jeton (LEGACY_WINS). Renvoie les noms repris."""
    env = os.environ if environ is None else environ
    taken = []
    for k in sorted(env):
        if k.startswith(LEGACY_ENV_PREFIX):
            new = "AMTHE_" + k[len(LEGACY_ENV_PREFIX):]
            # Le jeton est l'adresse du connecteur dans claude.ai. Un Blueprint
            # resynchronise ajoute un AMTHE_MCP_TOKEN neuf (generateValue) a cote
            # de l'ancien : garder l'ancien, sinon l'adresse change sans bruit.
            if new not in env or new in LEGACY_WINS:
                env[new] = env[k]
                taken.append(new)
    if taken:
        print(f"ATTENTION : {len(taken)} variable(s) {LEGACY_ENV_PREFIX}* reprise(s) sous AMTHE_* "
              f"({', '.join(taken)}). Renommez-les chez l'hebergeur.", file=sys.stderr, flush=True)
    return taken


def cmd_cloud(args):
    """Un seul conteneur chez un hebergeur (Render, Fly...) : serveur AMTHE en
    local, politique publiee depuis AMTHE_POLICY, puis le connecteur MCP
    distant sur le port public (PORT). Pour claude.ai : docs/CLAUDE_AI.md."""
    import time
    legacy_env()
    cfg = load_config(args)
    token = os.environ.get("AMTHE_MCP_TOKEN", "")
    if len(token) < 32:
        raise CliError("AMTHE_MCP_TOKEN manquant ou trop court (32 caracteres au moins) : rien ne demarre")
    binary = find_binary(args.binary)
    data = Path(cfg["data"]).resolve()
    data.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({"AMTHE_PORT": str(cfg["port"]), "AMTHE_BIND_HOST": "127.0.0.1"})
    env.setdefault("AMTHE_POLICY_AUTHORS", cfg["owner"])
    env["AMTHE_ACTION_DEFAULT"] = cfg["action_default"]
    env.setdefault("AMTHE_ANOMALY_MAX_PER_MIN", str(cfg.get("anomaly_max_per_min", 60)))
    env.setdefault("AMTHE_KB_VERIFY", "off")
    server = __import__("subprocess").Popen([str(binary)], cwd=data, env=env)
    for _ in range(240):
        if reachable(cfg):
            break
        if server.poll() is not None:
            raise CliError(f"le serveur AMTHE s'est arrete (code {server.returncode})")
        time.sleep(0.25)
    else:
        server.terminate()
        raise CliError("le serveur AMTHE ne repond pas")
    policy = os.environ.get("AMTHE_POLICY", "").replace("\\n", "\n").strip()
    if policy:
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".amthe", delete=False) as f:
            f.write(policy + "\n")
        try:
            rels = read_policy(f.name)
        finally:
            os.unlink(f.name)
        owner = registered(agent(cfg, cfg["owner"], create=True))
        with contextlib.redirect_stdout(io.StringIO()):
            owner.publish_policy(rels, server_key(cfg))
        print(f"politique publiee : {len(rels)} relation(s) par {cfg['owner']}", flush=True)
    os.environ["AMTHE_AGENT"] = os.environ.get("AMTHE_MCP_AGENT") or os.environ.get("AMTHE_AGENT") or "agent_claude"
    os.environ["AMTHE_HOST"], os.environ["AMTHE_PORT"] = cfg["host"], str(cfg["port"])
    os.environ.setdefault("AMTHE_SERVER_PUBLIC_KEY", server_key(cfg))   # pour les outils @guarded (demo)
    listen = f"0.0.0.0:{os.environ.get('PORT', '8765')}"
    print(f"connecteur MCP de {os.environ['AMTHE_AGENT']} sur {listen} : https://<votre-adresse>/mcp/<AMTHE_MCP_TOKEN>",
          flush=True)
    import signal
    import amthe_mcp_remote

    def stop(*_):                       # SIGTERM de l'hebergeur : arreter aussi le serveur AMTHE
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    try:
        return amthe_mcp_remote.main(["--listen", listen])
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except Exception:  # noqa: BLE001
            server.kill()


def cmd_status(args):
    cfg = load_config(args)
    up = reachable(cfg)
    print(f"serveur        {cfg['host']}:{cfg['port']} : {'joignable' if up else 'INJOIGNABLE (amthe serve)'}")
    try:
        print(f"cle publique   {server_key(cfg, args.server_key)}")
    except CliError as e:
        print(f"cle publique   inconnue : {e}")
    owner_key = key_file(cfg["owner"]).is_file()
    print(f"auteur         {cfg['owner']} : {'cle locale presente' if owner_key else 'pas encore de cle locale (amthe init, ou amthe policy apply la cree)'}")
    if up and owner_key:
        a = registered(agent(cfg, cfg["owner"]))
        with contextlib.redirect_stdout(io.StringIO()):
            pol = a._send_signed("policy_query", "server", [], {"request_id": f"status_{os.getpid()}"})
        enforced = pol.fields.get("authors_enforced") == "true"
        print(f"auteurs        {'imposes (AMTHE_POLICY_AUTHORS)' if enforced else 'NON imposes : toute regle compte'}")
        default = pol.fields.get("default", "?")
        print(f"sans regle     {'refus (AMTHE_ACTION_DEFAULT=deny)' if default == 'deny' else 'AUTORISE : tout ce qui n est pas interdit passe'}")
    tok = Path(cfg["data"]) / "amthe_adn.db.rest_token"
    print("tableau        http://127.0.0.1:8000/v1/dashboard#token=<jeton> (sur la machine du serveur ; "
          f"jeton : {tok if tok.is_file() else 'AMTHE_REST_TOKEN ou amthe_adn.db.rest_token'})")
    return 0 if up else 1


def cmd_policy_apply(args):
    cfg = load_config(args)
    rels = read_policy(args.file)
    if not rels:
        raise CliError(f"{args.file} : aucune regle")
    need_server(cfg)
    key = server_key(cfg, args.server_key)
    owner = registered(agent(cfg, cfg["owner"], create=True))
    import amthe_llm_agent as m
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            receipt = owner.publish_policy(rels, key)
    except m.PolicyNotConfirmed as e:
        raise CliError(f"politique non confirmee par le serveur : {e}") from None
    print(f"{len(rels)} relation(s) publiee(s) par {owner.name}, en vigueur (recu signe, policy_seq={receipt.get('policy_seq')})")
    return 0


def cmd_policy_analyze(args):
    """Analyse symbolique (Z3) d'un fichier de politique, sans serveur
    (2026-12-06, spec 8.4) : jamais / toujours / parfois permis, ce qu'une
    nouvelle version permet de plus ou de moins, regles mortes."""
    try:
        import amthe_analyze as an
    except ImportError:
        raise CliError("l'analyse demande z3 : pip install 'amthego[analyze]' (ou z3-solver)") from None
    rels = [r for r in read_policy(args.file) if r.get("modality")]
    if not rels:
        raise CliError(f"{args.file} : aucune regle (relation avec modality)")
    actions = [args.action] if args.action else sorted({r["object"] for r in rels})
    try:
        if args.against:
            old = [r for r in read_policy(args.against) if r.get("modality")]
            out = [an.diff(old, rels, args.agent, a, args.authors, args.default) for a in sorted({*actions, *(r["object"] for r in old)})]
        else:
            out = []
            for a in actions:
                res = an.analyze(rels, args.agent, a, args.authors, args.default)
                res["dead_rules"] = an.dead_rules(rels, args.agent, a, args.authors, args.default)
                out.append(res)
    except an.Unsupported as e:
        raise CliError(f"analyse impossible : {e}") from None
    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    for res in out:
        if args.against:
            if res["equivalent"]:
                print(f"  =    {args.agent} {res['action']} : memes decisions pour toutes les demandes")
            if res["widened"]:
                print(f"PLUS   {args.agent} {res['action']} : permis maintenant, refuse avant, par exemple {json.dumps(res['widened'], ensure_ascii=False)}")
            if res["narrowed"]:
                print(f"MOINS  {args.agent} {res['action']} : refuse maintenant, permis avant, par exemple {json.dumps(res['narrowed'], ensure_ascii=False)}")
            continue
        print(f"{res['verdict'].upper():9} {args.agent} {res['action']}")
        if res["allowed_example"] and res["verdict"] == "sometimes":
            print(f"          permis par exemple : {json.dumps(res['allowed_example'], ensure_ascii=False)}")
        for d in res["dead_rules"]:
            why = "ne s'applique jamais" if d["why"] == "never_applies" else "ne change jamais la decision"
            print(f"          regle {d['index'] + 1} morte ({why}) : {d['rule']['modality']} {d['rule']['object']} {d['rule']['attrs']}")
    widened = sum(1 for r in out if r.get("widened"))
    return 3 if (args.against and widened and args.fail_on_widen) else 0


def cmd_policy_simulate(args):
    """Ce que changerait ce fichier de politique, sans le publier (2026-12-05)."""
    cfg = load_config(args)
    rels = [r for r in read_policy(args.file) if r.get("modality")]
    if not rels:
        raise CliError(f"{args.file} : aucune regle (relation avec modality)")
    need_server(cfg)
    owner = registered(agent(cfg, cfg["owner"], create=True))
    import amthe_llm_agent as m
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            sims = owner.simulate_policy(rels, agent=args.agent, any_roles=args.any_roles)
    except m.ControlDenied as e:
        raise CliError(f"simulation refusee : {e.reason}") from None
    changed = 0
    for x in sims:
        mark = "CHANGE" if x.get("changed") == "true" else "  =   "
        changed += x.get("changed") == "true"
        amount = ""
        if x.get("max_amount_before") != x.get("max_amount_after"):
            amount = f"  montant max {x.get('max_amount_before')} -> {x.get('max_amount_after')}"
        print(f"{mark} {x['agent']} {x['action']} : {x['before']} -> {x['after']}{amount}"
              + ("" if x.get("complete") == "true" else "  (incomplet)"))
    print(f"{changed} decision(s) changee(s) sur {len(sims)} ; rien n'a ete publie")
    return 0


def cmd_policy_show(args):
    cfg = load_config(args)
    need_server(cfg)
    a = registered(agent(cfg, args.agent))
    with contextlib.redirect_stdout(io.StringIO()):
        text = a.policy_text(args.format)
    print(text)
    return 0


def cmd_agent_protect(args):
    """Chiffre la cle locale d'un agent avec AMTHE_KEY_PASSPHRASE (2026-12-03).
    Un fichier copie ne suffit plus a parler au nom de l'agent."""
    import amthe_llm_agent as m
    f = key_file(args.name)
    if not f.is_file():
        raise CliError(f"pas de cle locale pour {args.name!r} ({f})")
    pw = m.key_passphrase()
    if pw is None:
        raise CliError("definir AMTHE_KEY_PASSPHRASE ou AMTHE_KEY_PASSPHRASE_FILE")
    priv = m.read_private_key(f)
    m.write_private_key(f, priv, pw)
    print(f"cle chiffree : {f} (PKCS#8, mode 0600). Gardez la phrase secrete hors de cette machine.")
    return 0


def cmd_agent_add(args):
    cfg = load_config(args)
    need_server(cfg)
    existed = key_file(args.name).is_file()
    a = registered(agent(cfg, args.name, create=True))
    print(f"{a.name} enregistre ({'cle existante' if existed else 'nouvelle cle'} : {key_file(a.name)})")
    print(f"cle publique   {a.pub_key}")
    return 0


def cmd_check(args):
    cfg = load_config(args)
    need_server(cfg)
    a = registered(agent(cfg, args.agent))
    with contextlib.redirect_stdout(io.StringIO()):
        allowed, resp = a.request_action(args.action, args.amount)
    f = resp.fields
    print(f"{args.agent} -> {args.action}" + (f" (montant {args.amount})" if args.amount is not None else "") +
          f" : {'AUTORISE' if allowed else 'REFUSE'}")
    for k in ("reason", "rule", "approval_id", "expires_at"):
        if f.get(k):
            print(f"  {k:12} {f[k]}")
    return 0 if allowed else 2


def cmd_stop(args):
    cfg = load_config(args)
    need_server(cfg)
    owner = registered(agent(cfg, cfg["owner"]))
    import amthe_llm_agent as m
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            owner.emergency_stop(args.scope, on=not args.off, reason=args.reason)
    except m.ControlDenied as e:
        raise CliError(f"refuse par le serveur : {e}") from None
    print(f"arret d'urgence {args.scope} : {'leve' if args.off else 'ACTIF'}")
    return 0


def cmd_revoke(args):
    cfg = load_config(args)
    need_server(cfg)
    owner = registered(agent(cfg, cfg["owner"]))
    import amthe_llm_agent as m
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            owner.revoke_key(args.agent, reason=args.reason)
    except m.ControlDenied as e:
        raise CliError(f"refuse par le serveur : {e}") from None
    print(f"cle de {args.agent} revoquee. Elle ne revient qu'avec une nouvelle cle inscrite par l'auteur.")
    return 0


# ------------------------------------------------------------------ arbre (2026-11-29)
def _read_in(path):
    return sys.stdin.read() if path in (None, "-") else Path(path).read_text()


def _tree_headers(args):
    headers = list(args.header or [])
    if getattr(args, "headers_from", None):
        import amthe_compact
        headers += amthe_compact.tree_headers(json.loads(Path(args.headers_from).read_text()))
    return headers or None


def cmd_tree_encode(args):
    """JSON -> arbre indente, sans perte (aucun serveur necessaire)."""
    import amthe_compact
    try:
        data = json.loads(_read_in(args.file))
    except ValueError as e:
        raise CliError(f"JSON illisible : {e}") from None
    print(amthe_compact.encode_tree_indented(data, counts=args.counts, root_lines=args.root_lines))


def cmd_tree_decode(args):
    """Arbre indente -> JSON (mode tolerant et en-tetes attendus en option)."""
    import amthe_compact
    warnings = []
    try:
        data = amthe_compact.decode_tree_indented(_read_in(args.file), lenient=args.lenient, warnings=warnings,
                                                 headers=_tree_headers(args))
    except amthe_compact.CompactError as e:
        raise CliError(amthe_compact.tree_error_hint(e, _tree_headers(args))) from None
    for w in warnings:
        print(f"avertissement : {w}", file=sys.stderr)
    print(json.dumps(data, ensure_ascii=False, indent=None if args.compact else 2))


def cmd_tree_validate(args):
    """Relit l'arbre, puis le valide avec un JSON Schema existant (paquet jsonschema)."""
    import amthe_compact
    try:
        import jsonschema
    except ImportError:
        raise CliError("jsonschema manque : pip install jsonschema") from None
    try:
        data = amthe_compact.decode_tree_indented(_read_in(args.file), lenient=args.lenient, headers=_tree_headers(args))
    except amthe_compact.CompactError as e:
        raise CliError(amthe_compact.tree_error_hint(e, _tree_headers(args))) from None
    schema = json.loads(Path(args.schema).read_text())
    errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(data), key=lambda e: list(e.path))
    for e in errors:
        print(f"invalide : /{'/'.join(str(x) for x in e.path)} : {e.message}", file=sys.stderr)
    if errors:
        return 1
    print("valide")
    return 0


def cmd_tree_guide(args):
    import amthe_compact
    print(amthe_compact.tree_guide(json.loads(Path(args.sample).read_text()) if args.sample else None))


def cmd_doctor(args):
    import amthe_doctor
    if not args.data:
        d = Path(load_config()["data"])
        args.data = str(d) if d.is_dir() else None
    return amthe_doctor.execute(args)


# ------------------------------------------------------------------ entree
def parser():
    ap = argparse.ArgumentParser(prog="amthe", description="AMTHE : controle des agents IA, cle en main.",
                                 epilog="Autres commandes : " + ", ".join(PASSTHROUGH) + " (amthe <commande> --help).")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--owner", help="auteur de la politique (defaut : amthe.json, puis owner_ops)")
    common.add_argument("--host")
    common.add_argument("--port", type=int)
    common.add_argument("--data", help="dossier des donnees du serveur (defaut ./amthe-data)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", parents=[common], help="config, cle de l'auteur, politique d'exemple").set_defaults(fn=cmd_init)
    p = sub.add_parser("serve", parents=[common], help="demarre le serveur")
    p.add_argument("--binary", help="chemin de amthe_parser")
    p.set_defaults(fn=cmd_serve)
    p = sub.add_parser("cloud", parents=[common], help="hebergeur : serveur + politique (AMTHE_POLICY) + connecteur MCP distant")
    p.add_argument("--binary", help="chemin de amthe_parser")
    p.set_defaults(fn=cmd_cloud)
    p = sub.add_parser("status", parents=[common], help="etat du serveur et de la config")
    p.add_argument("--server-key")
    p.set_defaults(fn=cmd_status)
    pol = sub.add_parser("policy", help="politique").add_subparsers(dest="pcmd", required=True)
    p = pol.add_parser("apply", parents=[common], help="publie un fichier de politique")
    p.add_argument("file", help="fichier .amthe (compact) ou .json, ou - pour l'entree standard")
    p.add_argument("--server-key")
    p.set_defaults(fn=cmd_policy_apply)
    p = pol.add_parser("simulate", parents=[common], help="ce que changerait un fichier de politique, sans le publier")
    p.add_argument("file", help="fichier .amthe (compact), .json ou .yaml, ou - pour l'entree standard")
    p.add_argument("--agent", help="agent vise (obligatoire pour une regle sur role: ou group:)")
    p.add_argument("--any-roles", action="store_true", help="essayer toutes les combinaisons des roles cites")
    p.set_defaults(fn=cmd_policy_simulate)
    p = pol.add_parser("analyze", parents=[common], help="analyse symbolique (Z3), sans serveur : jamais/toujours/parfois, differences, regles mortes")
    p.add_argument("file", help="fichier .amthe (compact), .json ou .yaml")
    p.add_argument("--agent", required=True)
    p.add_argument("--action", help="une action (sinon toutes celles du fichier)")
    p.add_argument("--against", help="ancienne version : ce que la nouvelle permet de plus ou de moins")
    p.add_argument("--authors", default="only", choices=("only", "anyone"))
    p.add_argument("--default", default="deny", choices=("deny", "allow"))
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-widen", action="store_true", help="code de sortie 3 si la nouvelle version permet plus (CI)")
    p.set_defaults(fn=cmd_policy_analyze)
    p = pol.add_parser("show", parents=[common], help="politique effective d'un agent")
    p.add_argument("agent")
    p.add_argument("--format", default="phrases", choices=("phrases", "compact", "symboles"))
    p.set_defaults(fn=cmd_policy_show)
    ag = sub.add_parser("agent", help="agents").add_subparsers(dest="acmd", required=True)
    p = ag.add_parser("add", parents=[common], help="cree la cle d'un agent et l'enregistre")
    p.add_argument("name")
    p.set_defaults(fn=cmd_agent_add)
    p = ag.add_parser("protect", help="chiffre la cle locale d'un agent (AMTHE_KEY_PASSPHRASE)")
    p.add_argument("name")
    p.set_defaults(fn=cmd_agent_protect)
    p = sub.add_parser("check", parents=[common], help="demande une autorisation, comme le ferait l'agent")
    p.add_argument("agent")
    p.add_argument("action")
    p.add_argument("--amount")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("stop", parents=[common], help="arret d'urgence (auteur)")
    p.add_argument("scope", nargs="?", default="all", help="all, agent:<nom> ou action:<motif>")
    p.add_argument("--off", action="store_true", help="lever l'arret")
    p.add_argument("--reason")
    p.set_defaults(fn=cmd_stop)
    tr = sub.add_parser("tree", help="arbre indente AMTHE <-> JSON, sans serveur").add_subparsers(dest="tcmd", required=True)
    p = tr.add_parser("encode", help="JSON -> arbre indente")
    p.add_argument("file", nargs="?", default="-", help="fichier JSON, ou - pour l'entree standard")
    p.add_argument("--counts", default="head", choices=("head", "end", "line"))
    p.add_argument("--root-lines", action="store_true", help="un champ de la racine par ligne")
    p.set_defaults(fn=cmd_tree_encode)
    for name, fn, hlp in (("decode", cmd_tree_decode, "arbre indente -> JSON"),
                          ("validate", cmd_tree_validate, "relit l'arbre et le valide avec un JSON Schema")):
        p = tr.add_parser(name, help=hlp)
        p.add_argument("file", nargs="?", default="-", help="fichier de l'arbre, ou - pour l'entree standard")
        p.add_argument("--lenient", action="store_true", help="texte ecrit par un modele")
        p.add_argument("--header", action="append", help="en-tete attendu (repetable)")
        p.add_argument("--headers-from", help="fichier JSON exemple dont on prend les en-tetes")
        if name == "decode":
            p.add_argument("--compact", action="store_true", help="JSON sur une ligne")
        else:
            p.add_argument("--schema", required=True, help="fichier JSON Schema")
        p.set_defaults(fn=fn)
    p = tr.add_parser("guide", help="le format avec une demo (pour un modele)")
    p.add_argument("--sample", help="fichier JSON exemple : en-tetes exacts de ce document")
    p.set_defaults(fn=cmd_tree_guide)
    cf = sub.add_parser("config", help="configuration du serveur signee par le proprietaire").add_subparsers(dest="ccmd", required=True)
    p = cf.add_parser("sign", parents=[common], help="signe la configuration (JSON ou YAML {reglage: valeur})")
    p.add_argument("file")
    p.set_defaults(fn=cmd_config_sign)
    p = cf.add_parser("show", parents=[common], help="montre la configuration signee")
    p.set_defaults(fn=cmd_config_show)
    p = sub.add_parser("doctor", help="l'agent peut-il contourner la garde ? (lancer sous son identite)")
    import amthe_doctor
    amthe_doctor.add_arguments(p)
    p.set_defaults(fn=cmd_doctor)
    p = sub.add_parser("revoke", parents=[common], help="revoque la cle d'un agent (auteur)")
    p.add_argument("agent")
    p.add_argument("--reason")
    p.set_defaults(fn=cmd_revoke)
    return ap


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in PASSTHROUGH:
        mod, fn = PASSTHROUGH[argv[0]]
        sys.argv = [f"amthe-{argv[0]}", *argv[1:]]
        module = __import__(mod)
        return getattr(module, fn)() or 0
    args = parser().parse_args(argv)
    try:
        return args.fn(args) or 0
    except CliError as e:
        print(f"amthe : {e}", file=sys.stderr)
        return 1


def cli():
    sys.exit(main())


if __name__ == "__main__":
    cli()

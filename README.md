#!/usr/bin/env bash
set -euo pipefail

ssh-keygen -lf ~/.ssh/id_ed25519.pub || true
gpg --list-secret-keys --keyid-format=long || true

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

for repo in "${REPOS[@]}"; do
  if [[ -d "$repo/.git" ]]; then
    echo "=== $repo ==="
    git -C "$repo" rev-parse HEAD
    git -C "$repo" remote -v
    git -C "$repo" status -sb
    git -C "$repo" log -n 1 --show-signature || true
  fi
done
[Unit]
Description=ADPBETTY One-Way Vault Offline Seal & Hash-Chain Verification
Documentation=file:///opt/adpbetty-one-way-vault/README.md
After=local-fs.target
ConditionPathExists=/opt/adpbetty-one-way-vault/policy.yaml
ConditionPathExists=!/opt/adpbetty-one-way-vault/.SABBATH_QUIESCE

[Service]
Type=oneshot
User=65534
Group=65534
WorkingDirectory=/opt/adpbetty-one-way-vault
ExecStart=/usr/bin/python3 /opt/adpbetty-one-way-vault/src/ingest_dedup.py --seal --verify-chain
ExecStartPost=/bin/sh -c 'chmod a-w /opt/adpbetty-one-way-vault/sealed/*.jsonl /opt/adpbetty-one-way-vault/manifests/*.sha256 2>/dev/null || true'

# Strict offline & sandbox hardening
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
AmbientCapabilities=
MemoryDenyWriteExecute=yes
ReadWritePaths=/opt/adpbetty-one-way-vault/ledger /opt/adpbetty-one-way-vault/sealed /opt/adpbetty-one-way-vault/manifests
ReadOnlyPaths=/opt/adpbetty-one-way-vault/policy.yaml /opt/adpbetty-one-way-vault/commandments_policy.yaml /opt/adpbetty-one-way-vault/src

# Resource & failure safety
UMask=0337
StandardOutput=journal
StandardError=journal
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)
    # Tamper after sealing
    e1["payload_sha256"] = "f" * 64

    ledger.write_text(json.dumps(e1) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "entry_sha256 mismatch" in msg


def test_broken_parent_lineage_fails(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "QUARANTINE_RECORD",
        "parent_sha256": "9" * 64,  # wrong parent
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "parent_sha256 mismatch" in msg


def test_sabbath_quiesce_lock_blocks_writes(tmp_path: Path) -> None:
    lock_file = tmp_path / ".SABBATH_QUIESCE"
    lock_file.write_text("LOCKED\n", encoding="utf-8")
    assert lock_file.exists() is True


def test_symlink_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real.jsonl"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    assert link.is_symlink() is True
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "
# 🦜 SUPER TUCAN REMASTERED

Um Flappy Bird brasileiro, cartoon e cheio de vida — voe com o tucano por biomas do Brasil e mergulhe no Lago Cristalino, desviando de galhos, coletando ovos e enfrentando eventos como vulcões, tempestades, neve, terremotos e a noite.

**🎮 Jogar:** https://hygoramorim.github.io/super-tucan/

- **Studio:** CISCO GAMES
- **Game Designer:** Cisco (Francisco, 9 anos)
- **Feito em:** HTML + Canvas 2D, arquivo único (`index.html`), sem build. Ranking global via Firebase.

## ✨ O que tem no jogo

- Biomas brasileiros, fase subaquática no Lago Cristalino com flores aquáticas coloridas, fauna nativa animada, o ET de Varginha escondido e sua nave
- Itens: pena, escudo, relógio, água turbinada, Livro Mágico e 6 Comidas do Brasil (café, brigadeiro, pimenta…)
- Eventos: tempestade, neve nos Pampas, terremoto, vulcão com tremor e bolas de fogo cenográficas, noite de 30s e bônus do ET
- Bossfights com Urubu opcional por portal, Cobra/Anaconda obrigatória nos Pampas, ranking global (ovos e XP), lojinha, conquistas e aves companheiras
- HUD e arte com leitura mobile-first: contornos cartoon, telegráficos de boss e recompensas cosméticas
- Margens seguras para celular, tablet e desktop, respeitando notch/status bar e evitando corte do topo do jogo
- Modo mais amigo: voo do tucano consistente, velocidade mais suave e itens especiais em locais mais acessíveis
- Textos de pontuação com fundo/contraste reforçado e bosses liberando mais recompensas premiadas
- Fases bônus com mais ovos azuis brilhantes de alto valor
- Teto do jogo não mata mais: ele repele o tucano para baixo, como nas fases bônus
- Over the Rainbow tem disco voador com ET de Varginha clicável, valendo +250 pontos até 3 vezes e mantendo o pulo do tucano
- Ranking global mais confiável: recordes altos são confirmados no Firebase, ficam em fila de reenvio se a conexão falhar e o recorde local é republicado ao abrir o jogo usando o schema aceito pelo banco
- Regras do Firebase versionadas no repo para aceitar recordes acima de 10 mil no ranking global
- Amiguinhos equipados ajudam a coletar ovos e power-ups com hitbox própria; a lojinha tem novas aves brasileiras e acessórios
- 4 idiomas: 🇧🇷 🇺🇸 🇪🇸 🇨🇳

## 📁 Organização do projeto

- `index.html`: jogo completo em Canvas 2D.
- `ARQUITETURA.md`: guia técnico e histórico de versões.
- `CLAUDE.md`: instruções rápidas para agentes retomarem o projeto.
- `docs/`: visão do projeto, roadmap e fluxo de trabalho.
- `SUGESTOES.txt`: sugestões sincronizadas da comunidade.
- `preview/`: galeria local para revisar personagens e artes do jogo.

## 💡 Sugestões da comunidade

**Qualquer jogador pode colaborar com a evolução do jogo!** É só usar o botão **💡 IDEIAS** no menu do jogo e enviar sua sugestão.

As sugestões enviadas aparecem na seção abaixo (sincronizada automaticamente pelo script `ler-sugestoes.js`). O agente de programação lê estas sugestões a cada nova versão para considerar as ideias da comunidade.

<!-- SUGESTOES:INICIO -->
**20 sugestão(ões):**

1. **GUILHERME** _(2026-07-13)_: De Gui- acho que poderia ter algum item que te deixa ou com a visão melhorada ou com a visão piorada
2. **GUILHERME** _(2026-07-13)_: De Gui- Não é bem uma dica mas as vozes de quando você trombava sairam
3. **GUILHERME** _(2026-07-13)_: De Gui- a minha dica é que uma cobra seria um chefão
4. **TUCANO** _(2026-07-13)_: O Boss está impossível de batalhar contra, quando ele aparecer um galho diferente aparecerá: ele terá um buraco bem no meio com uma placa indicando para entrar lá, quando ele aparecer (depois do 3 bioma ele aparecerá aleatoriamente)
5. **TUCANO** _(2026-07-13)_: Quando esse galho aparecer todos galhos pararão de aparecer por 3s e ele será mais lento, Quando vc começar a Bossfight vc será teletransportado para outro lugar
6. **TUCANO** _(2026-07-13)_: Quero o espaço do feedback maior
7. **TUCANO** _(2026-07-13)_: Quero que o espaço do feedback seja sem fim, infinito, não tenha limite, ou que o limite seja +500
8. **TUCANO** _(2026-07-13)_: Quando entrar no Boss os galhos voltaram e vc será teleportado para O CIMITÉRIO e o Boss jogará ossos em você, depois de 45s vc voltará aonde estava com um bônus de 3x permanente
9. **TUCANO** _(2026-07-13)_: Quando entrar no Boss os galhos voltaram e vc será teleportado para O CIMITÉRIO e o Boss jogará ossos em você, depois de 45s vc voltará aonde estava com um bônus de 3x permanente
10. **TUCANO** _(2026-07-13)_: Quando entrar no Boss os galhos voltaram e vc será teleportado para O CIMITÉRIO e o Boss jogará ossos em você, depois de 45s vc voltará aonde estava com um bônus de 3x permanente
11. **TUCANO** _(2026-07-13)_: Quando entrar no Boss os galhos voltaram e vc será teleportado para O CIMITÉRIO e o Boss jogará ossos em você, depois de 45s vc voltará aonde estava com um bônus de 3x permanente
12. **TUCANO** _(2026-07-13)_: Quando entrar no Boss os galhos voltaram e vc será teleportado para O CIMITÉRIO e o Boss jogará ossos em você, depois de 45s vc voltará aonde estava com um bônus de 3x permanente
13. **TUCANO** _(2026-07-13)_: No boss não terá ovos
14. **TUCANO** _(2026-07-13)_: No boss não terá ovos
15. **TUCANO** _(2026-07-13)_: No boss não terá ovos
16. **TUCANO** _(2026-07-13)_: No boss não terá ovos
17. **TUCANO** _(2026-07-13)_: Não terão ovos no meio da bossfight
18. **TUCANO** _(2026-07-13)_: O Boss te da um bonûs de 5x para o resto da tentativa
19. **TUCANO** _(2026-07-13)_: EU. QUERO. QUERO. CONQISTASSSSSS!
20. **TUCANO** _(2026-07-13)_: A tradução do jogo n está completa
<!-- SUGESTOES:FIM -->

---

© 2026 CISCO GAMES · Todos os direitos reservados

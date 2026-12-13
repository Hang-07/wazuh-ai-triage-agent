from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..storage import Store

Kind = Literal["skills", "baselines"]
SCOPE_FIELDS = {"agent_id", "agent_name", "user", "rule_id", "source_ip"}
PREVIOUS_DEFAULT_SKILLS = {
    "triage": "# General triage\nIdentify the behavior the rule claims and what would confirm or contradict it. Correlate time, host and identity. Explain which observation supports each conclusion.\n",
    "powershell": "# PowerShell\nFor script alerts inspect command context, parent process and endpoint impact. Check authorized administration before labeling activity malicious.\n",
}


class Document(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(max_length=400)
    content: str = Field(min_length=1, max_length=8000)
    enabled: bool = True


def baseline(content):
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        raise ValueError("Expected a YAML mapping containing scope and expected.")
    scope = data.get("scope")
    if not isinstance(scope, dict) or not scope or set(scope) - SCOPE_FIELDS:
        raise ValueError("scope must specify an agent_id, agent_name, user, rule_id or source_ip.")
    if not all(isinstance(value, str) and value.strip() for value in scope.values()):
        raise ValueError("Scope values must be nonempty strings.")
    if not isinstance(data.get("expected"), str) or not data["expected"].strip():
        raise ValueError("expected must describe the approved activity.")
    return data


class Catalog:
    def __init__(self, store: Store):
        self.store = store
        with store.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""CREATE TABLE IF NOT EXISTS knowledge_documents
                (id INTEGER PRIMARY KEY, kind TEXT, name TEXT, description TEXT,
                 content TEXT, enabled INTEGER, version INTEGER, deleted INTEGER DEFAULT 0)""")
            conn.execute("CREATE TABLE IF NOT EXISTS job_knowledge (job_id TEXT PRIMARY KEY, snapshot TEXT)")
            if not conn.execute("SELECT 1 FROM knowledge_documents LIMIT 1").fetchone():
                folder = Path(__file__).resolve().parents[2] / "knowledge_base" / "skills"
                for path in sorted(folder.glob("*.md")):
                    content = path.read_text(encoding="utf-8")
                    conn.execute("""INSERT INTO knowledge_documents(kind,name,description,content,enabled,version)
                        VALUES ('skills',?,?,?,1,1)""", (path.stem, content.splitlines()[0].lstrip("# "), content))
            else:
                folder = Path(__file__).resolve().parents[2] / "knowledge_base" / "skills"
                for name, previous in PREVIOUS_DEFAULT_SKILLS.items():
                    path = folder / f"{name}.md"
                    if path.is_file():
                        content = path.read_text(encoding="utf-8")
                        conn.execute("""UPDATE knowledge_documents SET content=?, description=?, version=version+1
                            WHERE kind='skills' AND name=? AND content=? AND deleted=0""",
                            (content, content.splitlines()[0].lstrip("# "), name, previous))

    def list(self, kind):
        with self.store.connection() as conn:
            return [dict(row) for row in conn.execute(
                "SELECT * FROM knowledge_documents WHERE kind=? AND deleted=0 ORDER BY id", (kind,))]

    def snapshot(self, job_id, alert):
        with self.store.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT snapshot FROM job_knowledge WHERE job_id=?", (job_id,)).fetchone()
            if existing:
                return json.loads(existing[0])
            selected = []
            for row in conn.execute("SELECT * FROM knowledge_documents WHERE enabled AND NOT deleted ORDER BY id"):
                if row["kind"] == "baselines":
                    scope = baseline(row["content"])["scope"]
                    if any(getattr(alert, key) != value for key, value in scope.items()):
                        continue
                selected.append(dict(row))
            conn.execute("INSERT INTO job_knowledge VALUES (?,?)", (job_id, json.dumps(selected)))
            return selected

    def router(self):
        router = APIRouter(prefix="/api/v1/knowledge")

        @router.get("/{kind}")
        def list_items(kind: Kind):
            return self.list(kind)

        def values(kind, item):
            if kind == "baselines":
                try:
                    baseline(item.content)
                except (ValueError, yaml.YAMLError, RecursionError) as exc:
                    raise HTTPException(422, str(exc)) from exc
            return item.name, item.description, item.content, item.enabled

        @router.post("/{kind}", status_code=201)
        def create(kind: Kind, item: Document):
            with self.store.connection() as conn:
                row = conn.execute("""INSERT INTO knowledge_documents
                    (kind,name,description,content,enabled,version) VALUES (?,?,?,?,?,1)""",
                    (kind, *values(kind, item)))
                return {"id": row.lastrowid}

        @router.put("/{kind}/{identifier}")
        def update(kind: Kind, identifier: int, item: Document):
            with self.store.connection() as conn:
                row = conn.execute("""UPDATE knowledge_documents SET name=?,description=?,content=?,enabled=?,
                    version=version+1 WHERE id=? AND kind=? AND NOT deleted""", (*values(kind, item), identifier, kind))
                if not row.rowcount:
                    raise HTTPException(404, "Document not found")
            return {"id": identifier}

        @router.delete("/{kind}/{identifier}")
        def remove(kind: Kind, identifier: int):
            with self.store.connection() as conn:
                if not conn.execute("UPDATE knowledge_documents SET deleted=1 WHERE kind=? AND id=? AND NOT deleted",
                                    (kind, identifier)).rowcount:
                    raise HTTPException(404, "Document not found")
            return {"id": identifier}

        return router

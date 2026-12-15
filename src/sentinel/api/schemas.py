"""Typed Pydantic v2 API request and response contracts."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from sentinel.core.types import ObservableType


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PreferenceUpdateRequest(BaseModel):
    theme: str = Field(pattern="^(system|mocha-light|obsidian-dark)$")
    language: str = Field(pattern="^(en|tr)$")
    density: str = Field(pattern="^(compact|comfortable)$")


class LookupRequest(BaseModel):
    query: str = Field(min_length=1, max_length=4096)
    hint: ObservableType | None = None


class BulkLookupRequest(BaseModel):
    items: list[str] = Field(min_length=1, max_length=2000)


class ExtractPreviewRequest(BaseModel):
    text: str = Field(min_length=1, max_length=2_000_000)


class SourceToggleRequest(BaseModel):
    enabled: bool

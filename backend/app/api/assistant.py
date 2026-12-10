"""Module 10: AI Cybersecurity Assistant Endpoint."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.ai.assistant import CyberSecurityAssistant
from app.api.analysis import nlp_engine, url_scanner

router = APIRouter(prefix="/assistant", tags=["Module 10: AI Cybersecurity Assistant"])
assistant_service = CyberSecurityAssistant(nlp_engine=nlp_engine, url_scanner=url_scanner)


class AssistantQuery(BaseModel):
    message: str = Field(..., min_length=1, max_length=3000)
    language: str = Field(default="en", max_length=16)


@router.post("/chat")
def chat_with_assistant(payload: AssistantQuery):
    return assistant_service.respond(payload.message, language=payload.language)

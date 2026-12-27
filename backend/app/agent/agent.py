from agno.agent import Agent
from agno.models.groq import GroqModel

from app.core.config import settings

from app.agent.tools import TOOLS

from pathlib import Path

INSTRUCTIONS = (Path(__file__).parent / "instructions.md").read_text(encoding="utf-8")

def build_agent() -> Agent:
    """Constrói o agente com as ferramentas e instruções necessárias."""
    agent = Agent(
        model=GroqModel(
            model_name=settings.groq_model,
            temperature=settings.groq_temperature,
            max_tokens=settings.groq_max_tokens,
        ),
        tools=TOOLS,
        instructions=INSTRUCTIONS,
    )
    return agent
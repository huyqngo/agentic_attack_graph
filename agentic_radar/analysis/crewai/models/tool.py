from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class CrewAITool(BaseModel):
    name: str = Field(..., description="Name of the tool")
    custom: bool = Field(
        False, description="Indicator of whether it is a custom or predefined tool"
    )
    description: str = Field("", description="Short description of what the tool does")
    config: Dict[str, Optional[str]] = Field(
        default_factory=dict,
        description="Constructor keyword arguments for the tool instance",
    )
    functional_label: Optional[List[str]] = Field(
        None,
        description="Functional labels for the tool (e.g., ['search_query', 'read_local'] or ['send_email', 'read_email'])"
    )
    tier: Optional[int] = Field(
        None,
        description="Tier assignment for the tool (positive integer starting from 1)"
    )
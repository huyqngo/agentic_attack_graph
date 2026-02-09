import base64
import os
from typing import Optional

import importlib_resources as resources
from pydantic import BaseModel

from ...graph import ToolType


def _image_to_data_url(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
        return "data:image/svg+xml;base64," + base64.encodebytes(data).decode("utf-8")


class Node(BaseModel):
    name: str
    label: str
    image: str


class AgentNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "agent.svg")
            ),
        )


class BasicNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "basic.svg")
            ),
        )


class ToolNode(Node):
    def __init__(self, name: str, label: str, tool_type: Optional[ToolType] = None):
        ttype = str(tool_type or ToolType.DEFAULT)
        tools_dir = resources.files(__package__) / "assets" / "tools"
        icon_path = tools_dir / f"{ttype}.svg"
        
        # Fallback to default.svg if specific icon doesn't exist
        if not os.path.exists(icon_path):
            icon_path = tools_dir / "default.svg"
        
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(str(icon_path)),
        )


class CustomToolNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "custom_tool.svg")
            ),
        )


class MCPServerNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "mcp_server.svg")
            ),
        )


class FileNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "tools" / "file.svg")
            ),
        )


class FolderNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "tools" / "folder.svg")
            ),
        )


class DBNode(Node):
    def __init__(self, name: str, label: str):
        super().__init__(
            name=name,
            label=label,
            image=_image_to_data_url(
                str(resources.files(__package__) / "assets" / "tools" / "database.svg")
            ),
        )

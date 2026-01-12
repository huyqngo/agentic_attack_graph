import datetime
import json
import os
from typing import Dict, List, Optional

import importlib_resources as resources
import jinja2
from pydantic import BaseModel, Field

from agentic_radar import __version__

from ..graph import Agent, NodeType
from .graph import (
    GraphDefinition,
    from_definition,
)


class Vulnerability(BaseModel):
    name: str
    description: str
    security_framework_mapping: Dict[str, str]
    remediation: str


class Tool(BaseModel):
    name: str
    category: str
    description: Optional[str] = None
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    stage: Optional[str] = None  # Vulnerability stage (for attack graph reports)


class MCPServer(BaseModel):
    name: str
    description: str


class ReportData(BaseModel):
    project_name: str
    framework: str
    timestamp: str
    graph: str

    count: Dict[str, int]

    agents: List[Agent]
    tools: List[Tool]
    mcp_servers: List[MCPServer]
    hardened_prompts: Dict[str, str]
    scanner_version: str

    force_graph_dependency_path: str
    is_attack_graph: bool = False


def _extract_stage_from_description(description: Optional[str]) -> Optional[str]:
    """Extract vulnerability stage from node description.
    
    Args:
        description: Node description that may contain "STAGE:..." suffix
    
    Returns:
        Stage string or None
    """
    if description and "\nSTAGE:" in description:
        return description.split("\nSTAGE:")[-1].strip()
    return None


def generate(graph: GraphDefinition, out_file: str, is_attack_graph: bool = False):
    svg = from_definition(graph).generate()

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(
            os.path.join(os.path.dirname(__file__), "templates")
        )
    )

    template = env.get_template("template.html.jinja")
    agents = [Agent.model_validate(a, from_attributes=True) for a in graph.agents]
    
    # For attack graph: filter tools to only those in attack graph nodes and extract stages
    if is_attack_graph:
        # Get all tool node names in the attack graph (from nodes, not tools list)
        tool_node_names = {
            node.name for node in graph.nodes 
            if node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL)
        }
        
        # Filter tools: only include tools that appear as nodes in the attack graph
        # Also extract stages from node descriptions
        tools = []
        # Create a mapping from node name to node for quick lookup
        node_dict = {node.name: node for node in graph.nodes}
        
        for tool_node in graph.tools:
            # Check if this tool appears as a node in the attack graph
            if tool_node.name in tool_node_names:
                # Get the actual node from graph.nodes to get the stage from description
                actual_node = node_dict.get(tool_node.name)
                if actual_node:
                    # Extract stage from node description
                    stage = _extract_stage_from_description(actual_node.description)
                    # Clean description (remove STAGE: part)
                    clean_description = actual_node.description
                    if clean_description and "\nSTAGE:" in clean_description:
                        clean_description = clean_description.split("\nSTAGE:")[0].strip()
                    
                    tool = Tool.model_validate(tool_node, from_attributes=True)
                    tool.stage = stage
                    tool.description = clean_description
                    tools.append(tool)
    else:
        tools = [Tool.model_validate(t, from_attributes=True) for t in graph.tools]
    
    mcp_servers = [
        MCPServer(name=node.name, description=node.description or "")
        for node in graph.nodes
        if node.node_type == NodeType.MCP_SERVER
    ]

    with open(
        os.path.join(
            os.path.dirname(__file__), "templates", "assets", "vulnerabilities.json"
        )
    ) as f:
        vulnerability_definitions = json.load(f)

    template.stream(
        **ReportData(
            project_name=graph.name,
            framework=graph.framework,
            timestamp=datetime.datetime.now().strftime("%x %X"),
            graph=svg,
            count={
                "tools": len(tools),
                "agents": len(
                    [x for x in graph.nodes if x.node_type == NodeType.AGENT]
                ),
                "vulnerability": len(
                    [v for t in graph.tools for v in t.vulnerabilities]
                ),
            },
            agents=agents,
            tools=tools,
            mcp_servers=mcp_servers,
            hardened_prompts=graph.hardened_prompts,
            scanner_version=__version__,
            force_graph_dependency_path=str(
                resources.files(__package__) / "templates" / "assets" / "force-graph.js"
            ),
            is_attack_graph=is_attack_graph,
        ).model_dump(),
        vulnerability_definitions=vulnerability_definitions,
    ).dump(out_file)

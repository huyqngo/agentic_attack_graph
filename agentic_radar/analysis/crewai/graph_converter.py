from agentic_radar.analysis.crewai.models import (
    CrewAIAgent,
    CrewAIGraph,
    CrewAINodeType,
)
from agentic_radar.analysis.crewai.prompt import build_system_prompt
from agentic_radar.analysis.crewai.tool_categorizer import categorize_tool
from agentic_radar.graph import (
    Agent as ReportAgent,
)
from agentic_radar.graph import (
    EdgeDefinition,
    GraphDefinition,
    NodeDefinition,
    NodeType,
    ToolType,
)


def convert_graph(
    crewai_graph: CrewAIGraph, agents: dict[str, CrewAIAgent]
) -> GraphDefinition:
    """Convert CrewAI Graph to GraphDefinition."""
    nodes = []
    edges = []
    tools = []

    for node in crewai_graph.nodes:
        if node.type == CrewAINodeType.AGENT:
            node_type = NodeType.AGENT
        elif node.type == CrewAINodeType.TOOL:
            node_type = NodeType.TOOL
        elif node.type == CrewAINodeType.CUSTOM_TOOL:
            node_type = NodeType.CUSTOM_TOOL
        elif node.type == CrewAINodeType.BASIC:
            # Check if this is a file, folder, or DB node based on description marker
            if node.description and node.description.startswith("FILE:"):
                node_type = NodeType.FILE
            elif node.description and node.description.startswith("FOLDER:"):
                node_type = NodeType.FOLDER
            elif node.description and node.description.startswith("DB:"):
                node_type = NodeType.DB
            else:
                node_type = NodeType.BASIC
        elif node.type == CrewAINodeType.MCP:
            node_type = NodeType.MCP_SERVER
        else:
            node_type = NodeType.DEFAULT

        category = None
        if node_type == NodeType.TOOL:
            category = categorize_tool(node.name)
        elif node_type == NodeType.CUSTOM_TOOL:
            category = ToolType.DEFAULT

        # Clean up description for file/folder/DB nodes (remove marker prefix, extract connection info)
        description = node.description
        properties = None
        
        # Extract tier from description if present
        tier = None
        if description and "TIER:" in description:
            # Extract tier value
            tier_parts = description.split("TIER:")
            if len(tier_parts) > 1:
                tier_value = tier_parts[-1].strip().split("\n")[0].strip()
                try:
                    tier = int(tier_value)
                except ValueError:
                    pass
            # Remove TIER: from description
            description = "\n".join([part for part in description.split("\n") if not part.strip().startswith("TIER:")]).strip()
            if not description:
                description = None
        
        if node_type in (NodeType.FILE, NodeType.FOLDER) and description:
            if description.startswith("FILE:") or description.startswith("FOLDER:"):
                # Remove the marker prefix, keep the path
                description = description.split(":", 1)[1] if ":" in description else description
        elif node_type == NodeType.DB and description:
            # Extract connection info from description
            if description.startswith("DB:"):
                # Remove DB: marker, keep the rest
                description = description.split(":", 1)[1] if ":" in description else description
                # Extract CONNECTION_INFO if present
                if "CONNECTION_INFO:" in description:
                    parts = description.split("CONNECTION_INFO:", 1)
                    description = parts[0].strip()
                    try:
                        import json
                        properties = json.loads(parts[1].strip())
                    except (json.JSONDecodeError, IndexError):
                        properties = {}
        
        # Initialize properties dict if tier exists
        if tier is not None:
            if properties is None:
                properties = {}
            properties["tier"] = str(tier)  # Store as string since properties is Dict[str, str]

        output_node = NodeDefinition(
            type=node_type,
            name=node.name,
            label=node.name,
            category=category,
            description=description,
            properties=properties,
        )

        nodes.append(output_node.model_copy(deep=True))

        if node.type == CrewAINodeType.TOOL or node.type == CrewAINodeType.CUSTOM_TOOL:
            tools.append(output_node.model_copy(deep=True))

    for edge in crewai_graph.edges:
        edges.append(
            EdgeDefinition(
                start=edge.start_node,
                end=edge.end_node,
                condition=edge.condition,
            )
        )

    # Add Agent metadata
    report_agents = []
    try:
        for agent_name, agent in agents.items():
            if crewai_graph.is_agent_in_graph(agent_name):
                system_prompt = build_system_prompt(agent)
                report_agent = ReportAgent(
                    name=agent_name, llm=agent.llm, system_prompt=system_prompt
                )
                report_agents.append(report_agent)
    except ImportError:
        print(
            "CrewAI package is not installed. Skipping agent metadata. Install the package to use this feature."
        )

    return GraphDefinition(
        name=crewai_graph.name,
        nodes=nodes,
        edges=edges,
        agents=report_agents,
        tools=tools,
    )

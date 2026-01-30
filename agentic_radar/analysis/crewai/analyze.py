from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from agentic_radar.analysis.analyze import Analyzer
from agentic_radar.analysis.crewai.crew_process import infer_agent_connections
from agentic_radar.analysis.crewai.graph_converter import convert_graph
from agentic_radar.analysis.crewai.graph_enumerator import (
    GraphNode,
    enumerate_agent_tool_graph,
)
from agentic_radar.analysis.crewai.models import CrewAIAgent, CrewAIGraph
from agentic_radar.analysis.crewai.parsing import (
    collect_agents,
    collect_crews,
    collect_custom_tools,
    collect_dicts_and_mcp_params,
    collect_predefined_tools,
    collect_tasks,
)
from agentic_radar.analysis.crewai.parsing.interactive_labels import (
    prompt_for_functional_labels,
)
from agentic_radar.graph import GraphDefinition


def _add_mcp_nodes_to_graph(
    agents: Dict[str, CrewAIAgent],
    graph_nodes: List[GraphNode],
) -> None:
    """Add MCP server nodes to the graph nodes list.
    
    Args:
        agents: Dictionary of all agents
        graph_nodes: List of graph nodes to be updated (modified in place)
    """
    mcp_nodes_added: Set[str] = set()
    
    for agent in agents.values():
        for mcp_server in agent.mcp_servers:
            if mcp_server.name not in mcp_nodes_added:
                mcp_node = GraphNode(
                    node_type="mcp",
                    name=mcp_server.name,
                    obj=mcp_server
                )
                graph_nodes.append(mcp_node)
                mcp_nodes_added.add(mcp_server.name)


def _add_mcp_edges_to_graph(
    agents: Dict[str, CrewAIAgent],
    graph_edges: List[Tuple[str, str]],
) -> None:
    """Add bidirectional agent-to-mcp_server edges to the graph.
    
    Args:
        agents: Dictionary of all agents
        graph_edges: List of graph edges to be updated (modified in place)
    """
    for agent_name, agent in agents.items():
        for mcp_server in agent.mcp_servers:
            edge_forward = (agent_name, mcp_server.name)
            edge_backward = (mcp_server.name, agent_name)
            
            if edge_forward not in graph_edges:
                graph_edges.append(edge_forward)
            if edge_backward not in graph_edges:
                graph_edges.append(edge_backward)


class CrewAIAnalyzer(Analyzer):
    def __init__(self):
        super().__init__()

    def _parse_agents_tools_mcps(
        self,
        root_directory: str,
        project_root: Optional[str] = None,
        interactive: bool = True
    ) -> dict[str, CrewAIAgent]:
        """Parse agents and their tools from the CrewAI codebase.
        
        Args:
            root_directory: Path to input directory
            project_root: Path to project root (for YAML file lookup)
            interactive: Whether to prompt for missing functional labels
        """
        import os
        if project_root is None:
            project_root = os.getcwd()
        
        known_tool_aliases, predefined_tools = collect_predefined_tools(root_directory)
        
        # Collect custom tools (will load YAML labels automatically)
        custom_tools = collect_custom_tools(
            root_dir=root_directory,
            project_root=project_root,
            validate_labels=True
        )
        
        # Check for missing labels and prompt interactively if needed
        missing_labels = [
            tool_name for tool_name, tool in custom_tools.items()
            if not tool.functional_label  # None or empty list
        ]
        
        interactive_labels = {}
        if missing_labels and interactive:
            interactive_labels = prompt_for_functional_labels(
                missing_tools=missing_labels,
                interactive=interactive
            )
            
            # Re-collect with interactive labels merged
            if interactive_labels:
                custom_tools = collect_custom_tools(
                    root_dir=root_directory,
                    project_root=project_root,
                    validate_labels=True,
                    interactive_labels=interactive_labels
                )
        
        mcp_params = collect_dicts_and_mcp_params(root_directory)
        agents = collect_agents(
            root_dir=root_directory,
            known_tool_aliases=known_tool_aliases,
            predefined_tools=predefined_tools,
            custom_tools=custom_tools,
            mcp_params=mcp_params,
        )
        return agents

    def _parse_agent_connections(
        self, root_directory: str, agents: dict[str, CrewAIAgent]
    ) -> tuple[dict[str, list[str]], list[str], list[str]]:
        # print(agents)
        task_agent_mapping = collect_tasks(root_dir=root_directory, agents=set(agents.keys()))
        crew_task_mapping, crew_process_mapping = collect_crews(
            root_dir=root_directory, tasks=set(task_agent_mapping.keys())
        )
        # print("----------------")
        # print(crew_process_mapping)
        # print(crew_task_mapping)
        agent_connections, start_agents, end_agents = infer_agent_connections(
            task_agent_mapping, crew_task_mapping, crew_process_mapping, agents
        )

        graph_nodes, graph_edges = enumerate_agent_tool_graph(
            root_directory=root_directory,
            agents=agents,
            task_agent_mapping=task_agent_mapping,
        )
        # Add MCP server nodes and edges to the enumerated graph
        _add_mcp_nodes_to_graph(agents, graph_nodes)
        _add_mcp_edges_to_graph(agents, graph_edges)
        # Create a dictionary for quick node lookup by name
        
        # Add agent-to-agent edges from agent_connections to the enumerated graph
        for source_agent, connected_agents in agent_connections.items():
            for target_agent in connected_agents:
                # Add edge if not already present
                edge = (source_agent, target_agent)
                if edge not in graph_edges:
                    graph_edges.append(edge)
        

        # self.graph_enumeration_nodes = graph_nodes
        # self.graph_enumeration_edges = graph_edges

        return graph_nodes, graph_edges, agent_connections, start_agents, end_agents

    def analyze(
        self,
        root_directory: str,
        project_root: Optional[str] = None,
        interactive: bool = True
    ) -> GraphDefinition:
        """Analyze the CrewAI codebase and return the graph.
        
        Args:
            root_directory: Path to input directory
            project_root: Path to project root (for YAML file lookup)
            interactive: Whether to prompt for missing functional labels
        """
        agents = self._parse_agents_tools_mcps(
            root_directory=root_directory,
            project_root=project_root,
            interactive=interactive
        )
        # print(type(agents["researcher"]))

        graph_nodes, graph_edges, agent_connections, start_agents, end_agents = self._parse_agent_connections(
            root_directory=root_directory, agents=agents)
        

        crewai_graph = CrewAIGraph(name=Path(root_directory).name)

        # Import CrewAI node types
        from agentic_radar.analysis.crewai.models.graph import CrewAINode, CrewAINodeType, CrewAIEdge
        import json
        
        # Create nodes using namespaced names from graph_nodes
        for graph_node in graph_nodes:
            if graph_node.node_type == "agent":
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,
                        type=CrewAINodeType.AGENT,
                        description=None
                    )
                )
            elif graph_node.node_type == "tool":
                tool_type = CrewAINodeType.CUSTOM_TOOL if graph_node.obj.custom else CrewAINodeType.TOOL
                # Build description with functional label(s) if present
                description = graph_node.obj.description or ""
                if hasattr(graph_node.obj, 'functional_label') and graph_node.obj.functional_label:
                    # Handle both single label (list with one item) and multiple labels
                    labels = graph_node.obj.functional_label
                    if isinstance(labels, list):
                        # Join multiple labels with comma
                        labels_str = ",".join(labels)
                    else:
                        # Backward compatibility: single string
                        labels_str = labels
                    
                    if description:
                        description = f"{description}\nFUNCTIONAL_LABEL:{labels_str}"
                    else:
                        description = f"FUNCTIONAL_LABEL:{labels_str}"
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Namespaced: tool::agent
                        type=tool_type,
                        description=description
                    )
                )
            elif graph_node.node_type == "mcp":
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,
                        type=CrewAINodeType.MCP,
                        description=json.dumps(graph_node.obj.params) if hasattr(graph_node.obj, 'params') else None
                    )
                )
            elif graph_node.node_type == "file":
                # File nodes - use a special marker in description to identify them later
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Absolute path: "/path/to/file.txt"
                        type=CrewAINodeType.BASIC,
                        description=f"FILE:{graph_node.name}"  # Marker for later conversion
                    )
                )
            elif graph_node.node_type == "folder":
                # Folder nodes - use a special marker in description to identify them later
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Absolute path: "/path/to/folder"
                        type=CrewAINodeType.BASIC,
                        description=f"FOLDER:{graph_node.name}"  # Marker for later conversion
                    )
                )
        
        # Add START and END nodes
        crewai_graph.add_start_end_nodes(start_agents, end_agents)
        
        # Create edges using namespaced names
        for source, target in graph_edges:
            crewai_graph.edges.add(
                CrewAIEdge(
                    start_node=source,
                    end_node=target,
                    condition=None
                )
            )
        
        graph = convert_graph(crewai_graph, agents)
        return graph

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
from agentic_radar.analysis.crewai.parsing.interactive_tiers import (
    prompt_for_tiers,
)
from agentic_radar.analysis.crewai.parsing.custom_tier_labels import (
    load_custom_tier_labels_from_yaml,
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
        
        # Load YAML tiers for all nodes
        yaml_tiers = load_custom_tier_labels_from_yaml(
            project_root=project_root,
            input_dir=root_directory
        )
        
        # Collect custom tools (will load YAML labels automatically)
        custom_tools = collect_custom_tools(
            root_dir=root_directory,
            project_root=project_root,
            validate_labels=True,
            yaml_tiers=yaml_tiers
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
                    interactive_labels=interactive_labels,
                    yaml_tiers=yaml_tiers
                )
        
        # Collect tier information from custom tools (decorator tiers)
        tool_tiers = {}
        for tool_name, tool in custom_tools.items():
            if tool.tier is not None:
                tool_tiers[tool_name] = tool.tier
        
        # Merge tool tiers with YAML tiers (YAML takes precedence for tools if both exist)
        node_tiers = {**tool_tiers, **yaml_tiers}
        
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
    ) -> tuple[list, list, dict[str, list[str]], list[str], list[str], dict[str, dict[str, str]]]:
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

        graph_nodes, graph_edges, db_node_connection_info = enumerate_agent_tool_graph(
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

        return graph_nodes, graph_edges, agent_connections, start_agents, end_agents, db_node_connection_info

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

        graph_nodes, graph_edges, agent_connections, start_agents, end_agents, db_node_connection_info = self._parse_agent_connections(
            root_directory=root_directory, agents=agents)
        
        # Collect all node names for tier assignment
        all_node_names = {node.name for node in graph_nodes}
        all_node_names.add("START")
        all_node_names.add("END")
        
        # Get node_tiers from _parse_agents_tools_mcps (already loaded YAML and decorator tiers)
        # We need to access it, so let's store it as an instance variable or return it
        # For now, let's reload it here to be safe
        yaml_tiers = load_custom_tier_labels_from_yaml(
            project_root=project_root,
            input_dir=root_directory
        )
        
        # Collect tier information from custom tools (decorator tiers)
        tool_tiers = {}
        # We need to get custom_tools again - let's reload them
        from agentic_radar.analysis.crewai.parsing import collect_custom_tools
        custom_tools = collect_custom_tools(
            root_dir=root_directory,
            project_root=project_root,
            validate_labels=True
        )
        for tool_name, tool in custom_tools.items():
            if tool.tier is not None:
                tool_tiers[tool_name] = tool.tier
        
        # Merge tool tiers with YAML tiers
        node_tiers = {**tool_tiers, **yaml_tiers}
        
        # Find nodes without tiers
        missing_tiers = [
            node_name for node_name in all_node_names
            if node_name not in node_tiers
        ]
        
        # Prompt for missing tiers if interactive
        interactive_tiers = {}
        if missing_tiers and interactive:
            interactive_tiers = prompt_for_tiers(
                missing_nodes=missing_tiers,
                interactive=interactive,
                existing_tiers=node_tiers  # Pass existing tiers to show which are used
            )
            # Merge interactive tiers
            node_tiers.update(interactive_tiers)

        crewai_graph = CrewAIGraph(name=Path(root_directory).name)

        # Import CrewAI node types
        from agentic_radar.analysis.crewai.models.graph import CrewAINode, CrewAINodeType, CrewAIEdge
        import json
        
        # Create nodes using namespaced names from graph_nodes
        for graph_node in graph_nodes:
            # Get tier for this node
            tier = node_tiers.get(graph_node.name)
            tier_str = f"\nTIER:{tier}" if tier is not None else ""
            
            if graph_node.node_type == "agent":
                description = tier_str.strip() if tier_str else None
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,
                        type=CrewAINodeType.AGENT,
                        description=description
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
                
                # Add tier to description
                if tier_str:
                    description = f"{description}{tier_str}" if description else tier_str.strip()
                
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Namespaced: tool::agent
                        type=tool_type,
                        description=description
                    )
                )
            elif graph_node.node_type == "mcp":
                description = json.dumps(graph_node.obj.params) if hasattr(graph_node.obj, 'params') else None
                if description and tier_str:
                    description = f"{description}{tier_str}"
                elif tier_str:
                    description = tier_str.strip()
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,
                        type=CrewAINodeType.MCP,
                        description=description
                    )
                )
            elif graph_node.node_type == "file":
                # File nodes - use a special marker in description to identify them later
                description = f"FILE:{graph_node.name}"
                if tier_str:
                    description = f"{description}{tier_str}"
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Absolute path: "/path/to/file.txt"
                        type=CrewAINodeType.BASIC,
                        description=description
                    )
                )
            elif graph_node.node_type == "folder":
                # Folder nodes - use a special marker in description to identify them later
                description = f"FOLDER:{graph_node.name}"
                if tier_str:
                    description = f"{description}{tier_str}"
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # Absolute path: "/path/to/folder"
                        type=CrewAINodeType.BASIC,
                        description=description
                    )
                )
            elif graph_node.node_type == "db":
                # DB nodes - use a special marker in description to identify them later
                # Store connection info as JSON in description
                connection_info = db_node_connection_info.get(graph_node.name, {}) if db_node_connection_info else {}
                connection_json = json.dumps(connection_info) if connection_info else "{}"
                description = f"DB:{graph_node.name}\nCONNECTION_INFO:{connection_json}"
                if tier_str:
                    description = f"{description}{tier_str}"
                crewai_graph.nodes.add(
                    CrewAINode(
                        name=graph_node.name,  # DB node name: "postgresql::user::database::table"
                        type=CrewAINodeType.BASIC,
                        description=description
                    )
                )
        
        # Add START and END nodes
        try:
            crewai_graph.add_start_end_nodes(start_agents, end_agents)
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:369","message":"Added START/END nodes","data":{"start_agents":start_agents,"end_agents":end_agents},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
        except Exception as e:
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:369","message":"Error adding START/END nodes","data":{"error":str(e),"error_type":type(e).__name__},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
            raise
        
        # Add tier to START and END nodes if they have tiers
        # Since CrewAINode is frozen, we need to replace the nodes rather than modify them
        start_tier = node_tiers.get("START")
        end_tier = node_tiers.get("END")
        # #region debug log
        with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
            import json
            f.write(json.dumps({"location":"analyze.py:372","message":"Checking START/END tiers","data":{"start_tier":start_tier,"end_tier":end_tier},"timestamp":int(__import__('time').time()*1000)}) + '\n')
        # #endregion
        if start_tier or end_tier:
            # Find and replace START and END nodes with new instances that include tier
            nodes_to_remove = []
            nodes_to_add = []
            
            for node in crewai_graph.nodes:
                if node.name == "START" and start_tier:
                    # #region debug log
                    with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                        import json
                        f.write(json.dumps({"location":"analyze.py:380","message":"Replacing START node","data":{"old_desc":node.description,"new_tier":start_tier},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                    # #endregion
                    nodes_to_remove.append(node)
                    nodes_to_add.append(
                        CrewAINode(
                            name="START",
                            type=CrewAINodeType.BASIC,
                            description=f"TIER:{start_tier}"
                        )
                    )
                elif node.name == "END" and end_tier:
                    # #region debug log
                    with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                        import json
                        f.write(json.dumps({"location":"analyze.py:394","message":"Replacing END node","data":{"old_desc":node.description,"new_tier":end_tier},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                    # #endregion
                    nodes_to_remove.append(node)
                    nodes_to_add.append(
                        CrewAINode(
                            name="END",
                            type=CrewAINodeType.BASIC,
                            description=f"TIER:{end_tier}"
                        )
                    )
            
            # Remove old nodes and add new ones
            try:
                for node in nodes_to_remove:
                    crewai_graph.nodes.discard(node)
                # #region debug log
                with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                    import json
                    f.write(json.dumps({"location":"analyze.py:417","message":"Removed old START/END nodes","data":{"removed_count":len(nodes_to_remove)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                # #endregion
                for node in nodes_to_add:
                    crewai_graph.nodes.add(node)
                # #region debug log
                with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                    import json
                    f.write(json.dumps({"location":"analyze.py:422","message":"Added new START/END nodes","data":{"added_count":len(nodes_to_add)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                # #endregion
            except Exception as e:
                # #region debug log
                with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                    import json
                    f.write(json.dumps({"location":"analyze.py:425","message":"Error during node replacement","data":{"error":str(e),"error_type":type(e).__name__,"removed_count":len(nodes_to_remove),"added_count":len(nodes_to_add)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                # #endregion
                raise
            
            # #region debug log
            # Verify the replacement worked
            start_node_after = None
            end_node_after = None
            for node in crewai_graph.nodes:
                if node.name == "START":
                    start_node_after = node
                elif node.name == "END":
                    end_node_after = node
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:440","message":"Successfully replaced START/END nodes","data":{"removed_count":len(nodes_to_remove),"added_count":len(nodes_to_add),"start_node_desc":start_node_after.description if start_node_after else None,"end_node_desc":end_node_after.description if end_node_after else None},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
        
        # #region debug log
        with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
            import json
            f.write(json.dumps({"location":"analyze.py:456","message":"Completed START/END tier assignment, proceeding to create edges","data":{},"timestamp":int(__import__('time').time()*1000)}) + '\n')
        # #endregion
        
        # Create edges using namespaced names
        try:
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:473","message":"Creating edges","data":{"edge_count":len(graph_edges)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
            for source, target in graph_edges:
                crewai_graph.edges.add(
                    CrewAIEdge(
                        start_node=source,
                        end_node=target,
                        condition=None
                    )
                )
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:485","message":"Edges created, converting graph","data":{},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
        except Exception as e:
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                import traceback
                f.write(json.dumps({"location":"analyze.py:488","message":"Error creating edges","data":{"error":str(e),"error_type":type(e).__name__,"traceback":traceback.format_exc()},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
            raise
        
        try:
            graph = convert_graph(crewai_graph, agents)
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                f.write(json.dumps({"location":"analyze.py:496","message":"Graph converted successfully","data":{},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
            return graph
        except Exception as e:
            # #region debug log
            with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                import json
                import traceback
                f.write(json.dumps({"location":"analyze.py:500","message":"Error converting graph","data":{"error":str(e),"error_type":type(e).__name__,"traceback":traceback.format_exc()},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            # #endregion
            raise

import html

from agentic_radar.graph import GraphDefinition


def sanitize_text(text: str) -> str:
    return html.escape(text)


def sanitize_graph(graph: GraphDefinition) -> None:
    nodes = graph.nodes
    edges = graph.edges
    tools = graph.tools

    # #region debug log
    try:
        with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
            import json
            f.write(json.dumps({"location":"utils.py:10","message":"Starting sanitize_graph","data":{"node_count":len(nodes),"edge_count":len(edges),"tool_count":len(tools)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
    except:
        pass
    # #endregion

    for node in nodes:
        try:
            if node.name is not None:
                node.name = sanitize_text(node.name)
            if node.description is not None:
                # #region debug log
                try:
                    with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                        import json
                        f.write(json.dumps({"location":"utils.py:22","message":"Sanitizing node description","data":{"node_name":node.name,"node_type":str(node.node_type)},"timestamp":int(__import__('time').time()*1000)}) + '\n')
                except:
                    pass
                # #endregion
                node.description = sanitize_text(node.description)
            if node.label is not None:
                node.label = sanitize_text(node.label)
        except Exception as e:
            # #region debug log
            try:
                with open('/Users/huyngo/Desktop/Research/agentic_attack_graph/.cursor/debug.log', 'a') as f:
                    import json
                    import traceback
                    f.write(json.dumps({"location":"utils.py:32","message":"Error sanitizing node","data":{"node_name":node.name if hasattr(node, 'name') else 'unknown',"error":str(e),"error_type":type(e).__name__,"traceback":traceback.format_exc()},"timestamp":int(__import__('time').time()*1000)}) + '\n')
            except:
                pass
            # #endregion
            raise
    for edge in edges:
        if edge.start is not None:
            edge.start = sanitize_text(edge.start)
        if edge.end is not None:
            edge.end = sanitize_text(edge.end)

    for tool in tools:
        if tool.name is not None:
            tool.name = sanitize_text(tool.name)
        if tool.description is not None:
            tool.description = sanitize_text(tool.description)
        if tool.label is not None:
            tool.label = sanitize_text(tool.label)

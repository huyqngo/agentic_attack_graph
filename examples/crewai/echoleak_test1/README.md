# Echoleak Test 1

This test case demonstrates custom tools with functional labels defined using decorator parameters.

## Tools

All 3 custom tools are labeled via the `@tool(functional_label="...")` decorator:

1. **SearchTool** - `search_query` label
2. **ReadFileTool** - `read_local` label  
3. **ScrapeTool** - `search_url` label

## Running the Test

```bash
agentic-radar scan crewai -i echoleak_test1/src/echoleak_test1
```

All tools should be automatically detected with their functional labels from the decorators.

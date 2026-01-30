# Echoleak Test 2

This test case demonstrates custom tools with mixed labeling methods (decorator + YAML).

## Tools

1. **SearchTool** - Labeled via decorator: `@tool(functional_label="search_query")`
2. **DatabaseQueryTool** - Labeled via YAML file: `.agentic_radar_labels.yaml` with `search_database`

## Running the Test

```bash
agentic-radar scan crewai -i echoleak_test2/src/echoleak_test2
```

- SearchTool should get its label from the decorator
- DatabaseQueryTool should get its label from the YAML file

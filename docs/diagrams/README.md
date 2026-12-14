# Diagram sources

Mermaid sources for the SVGs on the [How it works](../content/docs/how-it-works.mdx) and [Egress guard](../content/docs/commands/egress-guard.mdx)
pages. Each `<name>.mmd` renders to `../public/images/how-it-works/<name>.svg`.

After editing a diagram, re-render it from the repo root:

```bash
npx -y @mermaid-js/mermaid-cli -i docs/diagrams/<name>.mmd -o docs/public/images/how-it-works/<name>.svg -b transparent
```

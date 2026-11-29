// Files the GUI bundle imports as text (vite's ?raw).
declare module "*.svg?raw" {
  const content: string
  export default content
}

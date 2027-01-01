/// <reference types="vite/client" />

declare module '*.css?url&no-inline' {
  const stylesheetUrl: string
  export default stylesheetUrl
}

interface Window {
  lucide?: {
    createIcons: () => void
  }
}

import { useEffect, useState } from "react";

export function App() {
  const [health, setHealth] = useState<string>("checking...");

  useEffect(() => {
    fetch("/api/v1/readyz")
      .then((r) => r.json())
      .then((d) => setHealth(`${d.status} (sources: ${d.sources_seeded})`))
      .catch(() => setHealth("unreachable"));
  }, []);

  return (
    <main style={{ padding: "2rem", fontFamily: "system-ui, sans-serif" }}>
      <h1>Operation Sentinel</h1>
      <p>Backend readiness: {health}</p>
    </main>
  );
}

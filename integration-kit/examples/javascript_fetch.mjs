const baseUrl = process.env.OCT_URL || "http://127.0.0.1:18400";
const res = await fetch(`${baseUrl}/api/v1/lookup`, {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${process.env.OCT_TOKEN}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ query: "1.10.16.42" }),
});
console.log(await res.json());

$OctUrl = if ($env:OCT_URL) { $env:OCT_URL } else { "http://127.0.0.1:18400" }
$Headers = @{ Authorization = "Bearer $env:OCT_TOKEN"; "Content-Type" = "application/json" }
Invoke-RestMethod -Uri "$OctUrl/api/v1/lookup" -Method Post -Headers $Headers -Body '{"query":"1.10.16.42"}' | ConvertTo-Json -Depth 5

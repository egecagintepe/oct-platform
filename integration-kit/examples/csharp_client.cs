using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;

class OctClientExample {
    static async Task Main() {
        using var client = new HttpClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", Environment.GetEnvironmentVariable("OCT_TOKEN"));
        var content = new StringContent("{\"query\":\"1.10.16.42\"}", Encoding.UTF8, "application/json");
        var resp = await client.PostAsync("http://127.0.0.1:18400/api/v1/lookup", content);
        Console.WriteLine(await resp.Content.ReadAsStringAsync());
    }
}

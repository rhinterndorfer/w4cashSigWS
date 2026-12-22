using Microsoft.Win32;
using System;
using System.ServiceModel;
using System.Text;

int port;

Console.WriteLine("Start");

using (var key = Registry.CurrentUser.OpenSubKey(
           @"Software\w4cash\w4cashSig"))
{
    port = key?.GetValue("SigPort") is object value
        ? Convert.ToInt32(value)
        : 80;
}

var address = new EndpointAddress(
    $"http://localhost:{port}/Temporary_Listen_Addresses/w4cashSig");


Console.WriteLine($"Open client for {address}");

using(var client = new ServiceReferenceSig.SigClient(
        new BasicHttpBinding(),
        address
    )
)
{
    client.Open();

    Console.WriteLine(client.GetInfoZDAIdAsync().GetAwaiter().GetResult());
    
    byte[] result = client.SignAsync(UnicodeEncoding.Unicode.GetBytes("TEST")).GetAwaiter().GetResult();

    Console.WriteLine(Convert.ToBase64String(result));

    client.Close();
}


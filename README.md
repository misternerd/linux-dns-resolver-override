# linux_override_dns_resolver

**TL;DR:** Temporarily override the DNS server for a command in Linux.


This library allows you to temporarily override the DNS server for a command in Linux without having to
change the system.

It works by overriding the `getaddrinfo` function from libc with a custom implementation that queries
a specified DNS server.

**Beware** that the library is just a quick hack and shouldn't be used in production. It only allows
resolving A and AAAA records, falling through for everything else to the system resolver.


## How to use

You'll need to compile the library (`cargo build --release`), so you'll get `liblinux_override_dns_resolver.so`.

Next, you'll have to set your custom DNS server in the terminal where you want to run the command:

```bash
# Example for the Google DNS server
export OVERRIDE_DNS_SERVER=8.8.8.8
```

Now, you can run your command with the library preloaded. Here's an example with `curl`:

```bash
LD_PRELOAD=/path/to/liblinux_override_dns_resolver.so curl https://example.org
```

If it works, you'll see the message `DNS_RESOLVE_OVERRIDE: USING CUSTOM DNS SERVER=8.8.8.8` on stderr.
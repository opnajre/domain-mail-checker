# Domain Mail Checker 📧

Ek chhota sa free tool jo batata hai ki kisi domain par **email aa sakta hai ya nahi** — MX aur SPF DNS records check karke.

A small free tool that tells you whether a domain can **receive email**, by checking its MX and SPF DNS records. Pure Python standard library, no installs needed.

## Kyun banaya? / Why?

Free domain le liya, lekin mail nahi aa raha? Aksar problem MX record ki hoti hai. Ye tool ek command me bata deta hai ki record sahi laga hai ya nahi — bina kisi website par gaye.

Got a free domain but mail is not arriving? Usually the MX record is missing or wrong. This tool tells you in one command.

## Use kaise karein / Usage

```bash
python3 domain_mail_checker.py yourdomain.com
```

Example output:

```
yourdomain.com
--------------
MX records (mail servers):
   10  mx.example-provider.com
SPF record: v=spf1 include:example-provider.com -all
Can receive email: YES - can receive email
```

Ek saath kai domain bhi check kar sakte ho:

```bash
python3 domain_mail_checker.py domain1.com domain2.io
python3 domain_mail_checker.py --json yourdomain.com
```

Python 3 chahiye, bas. Koi package install nahi karna.

## Free domain par email setup — simple guide

1. **Free domain lo** — jaise DigitalPlat (qzz.io), EU.org, ya freedns.my (us.ci). Dhyan do: har free domain permanent nahi hota, renewal date yaad rakho.
2. **DNS kisi achhe provider par rakho** — domain ke nameserver Cloudflare par point kar do, wahan records lagana asaan hai.
3. **MX record lagao** — apne mail provider ka MX host aur priority dalo (jaise `10 mx.provider.com`). Bina MX ke mail aayega hi nahi.
4. **SPF record lagao** — ek TXT record: `v=spf1 include:provider.com -all`. Isse tumhari bheji mail spam me kam jayegi. Ek domain par **ek hi** SPF record rakho; dusra provider jodna ho to usi record me `include:` badhao, naya record mat banao.
5. **Check karo** — is tool se verify karo, phir ek test mail bhej kar dekho. DNS change ko failne me kuch minute se kuch ghante lag sakte hain.

### Aam galtiyan / Common mistakes

- MX record hi nahi lagaya, ya galat host dala.
- Do SPF records bana diye — dono invalid ho jate hain.
- Domain expire ho gaya kyunki free renewal bhool gaye. Reminder laga lo!
- Kuch free subdomain services MX/NS record lagane hi nahi deti — pehle check kar lo ki MX allowed hai.

## Kaise kaam karta hai / How it works

Tool seedha DNS server (8.8.8.8) ko raw DNS query bhejta hai aur MX/TXT answers parse karta hai — sirf Python standard library use hoti hai, `dnspython` ki zaroorat nahi.

## License

MIT — free to use, copy aur modify karo. See [LICENSE](LICENSE).

Made by [@opnajre](https://github.com/opnajre) 🇮🇳

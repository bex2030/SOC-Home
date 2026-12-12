# SOC-Home | Splunk وActive Directory


ربطت خادم الدومين `DC-01` بنسخة Splunk Enterprise الموجودة على جهازي الرئيسي. هدفي جمع Windows Event Logs والتدرب على تحليلها باستخدام SPL، مع توفير الذاكرة التي كان سيحتاجها جهاز افتراضي آخر لتشغيل Splunk.

> [!IMPORTANT]
> **آخر نتيجة موثقة** — وصلت سجلات Security وSystem وApplication وSetup. ظهر سجل Security جديد بعد التحويل إلى Splunk Free. ما زال البحث في بيانات اللاب محظورًا بسبب الترخيص، وأرسلت طلبًا إلى Splunk وأنتظر الرد. إذا رجعت لهذا الملف لاحقًا، ابدأ من [فحص الحالة](#check).

## فهرس المرجع

- [فحص الحالة في دقائق](#check)
- [الأجهزة والشبكة ومسار البيانات](#network)
- [تشخيص النسخة القديمة والعمليات](#initial)
- [تفعيل الاستقبال وضبط الجدار الناري](#receiver)
- [تنزيل Universal Forwarder وتثبيته](#install)
- [إثبات الاتصال ووصول السجلات](#proof)
- [مشكلة الترخيص وتسلسل المحاولات](#license)
- [الخيارات والمراسلة والمتابعة](#followup)
- [استعلامات SPL بعد عودة البحث](#spl)
- [الأعطال الشائعة والتوسعة والمصادر](#next)

<a id="check"></a>

## 1. فحص الحالة في دقائق

هذه أوامر قراءة فقط. أشغّل كل مجموعة في PowerShell على الجهاز المحدد. لا أعيد إنشاء قاعدة Firewall ولا أضيف البورت مرة أخرى عند فحص اللاب.

### على الجهاز الرئيسي — Windows 11

```powershell
$Splunk = 'C:\Program Files\Splunk'
Get-Service Splunkd
Get-NetTCPConnection -LocalPort 9997 -State Listen
& "$Splunk\bin\splunk.exe" list licenser-groups
Get-Content "$Splunk\var\log\splunk\license_usage.log" -Tail 2000 |
    Select-String 'h="DC-01"' | Select-Object -Last 5
```

أفحص حالة `Running`، ثم وجود `Listen`، ثم المجموعة التي يظهر تحتها `is_active:1`. في آخر خمسة أسطر أراجع **وقت الحدث** واسم الجهاز ونوع السجل. ظهور سطر قديم يثبت وصولًا سابقًا فقط. إذا لم يظهر شيء، أبحث في كامل الملف وأراجع اسم المضيف ووقت آخر نشاط.

### داخل الجهاز الوهمي — DC-01

```powershell
hostname
Get-Service SplunkForwarder
Test-NetConnection 192.168.121.1 -Port 9997
Get-NetTCPConnection -RemoteAddress 192.168.121.1 -RemotePort 9997 -State Established
```

| ما أريد التحقق منه | الدليل | حدود الدليل |
|---|---|---|
| هل يمكن الوصول إلى المستقبل؟ | `TcpTestSucceeded : True` | الاختبار يفتح اتصالًا مؤقتًا |
| هل توجد جلسة قائمة؟ | `Established` | أراجع `OwningProcess` إذا احتجت تحديد البرنامج |
| هل سُجّل استهلاك بيانات السيرفر؟ | `h="DC-01"` مع `b` أكبر من صفر في `license_usage.log` | لا يؤكد أن البحث متاح |
| هل أستطيع تحليل الأحداث؟ | نجاح بحث SPL وعرض أحداث حديثة | هذا الفحص بقي معلقًا |

<a id="network"></a>

## 2. الأجهزة والشبكة ومسار البيانات

استخدمت جهازًا بمعالج Intel Core i5-12400F وذاكرة 16 GB وقرص SSD بسعة 1 TB. شغّلت Splunk على Windows 11 نفسه، وWindows Server 2022 Standard Evaluation داخل VMware. الدومين في [مشروع AD Home Lab](https://github.com/bex2030/AD-Home-Lab) هو `cyber.local`.

```mermaid
flowchart TD
  A["DC-01 · Windows Server 2022"] --> B["Windows Event Logs"]
  B --> C["Universal Forwarder · 192.168.121.157"]
  C -->|"VMnet8 · TCP 9997"| D["Splunk Enterprise · 192.168.121.1"]
  D --> E["Indexer · OSAMA"]
  E --> F["Search & Reporting · SPL"]
```

### العناوين التي ظهرت فعليًا

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
    Select-Object InterfaceAlias,IPAddress,PrefixLength
```

| الواجهة | العنوان | الاستخدام في اللاب |
|---|---|---|
| VMware Network Adapter VMnet8 | `192.168.121.1/24` | عنوان الجهاز الرئيسي الذي اتصل به السيرفر |
| Ethernet | `192.168.100.24/24` | شبكة المنزل |
| VMware Network Adapter VMnet1 | `192.168.32.1/24` | شبكة VMware أخرى، عادة Host-only |
| Loopback | `127.0.0.1/8` | الوصول المحلي من نفس الجهاز |
| Ethernet0 داخل DC-01 | `192.168.121.157` | عنوان المصدر وقت الاختبار |

`/24` يعادل `255.255.255.0`. اخترت عنوان الواجهة المتصلة بشبكة الـ VM. لو كتبت `localhost` داخل السيرفر فسيتصل بنفسه. عند إعادة بناء اللاب أراجع العناوين من جديد لأن DHCP وإعدادات VMware قد تتغير.

| TCP Port | الوظيفة | الاستخدام هنا |
|---|---|---|
| `8000` | Splunk Web | المتصفح على الجهاز الرئيسي |
| `8089` | Management API وDeployment Server | إدارة Splunk، تركت إعداد Deployment Server فارغًا |
| `9997` | Splunk-to-Splunk Receiving | الوجهة التي يرسل لها الـ Forwarder |
| `8088` | HTTP Event Collector (HEC) | غير مستخدم في هذا الربط |

> [!WARNING]
> بعد تفعيل Splunk Free يمكن لمن يصل إلى واجهة الإدارة الحصول على صلاحيات إدارية دون تسجيل دخول. كانت الواجهتان `8000` و`8089` تستمعان على `0.0.0.0`. أراجع قواعد Windows Firewall وأحصر الإدارة محليًا، خصوصًا قبل تشغيل أجهزة لاب غير موثوقة. قاعدة `9997` لا تحمي منفذي الإدارة. لم أوثّق اختبار عزلهما أو إعداد TLS في هذه الجلسة.

<a id="initial"></a>

## 3. تشخيص النسخة القديمة والعمليات

بدأت بنسخة Splunk موجودة مسبقًا. شغّلت الأوامر التالية على الجهاز الرئيسي لمعرفة ما يستمع محليًا وما يحاول الاتصال بالخارج.

```powershell
netstat -ano
netstat -ano | findstr LISTENING
netstat -ano | findstr :9997
tasklist /FI "PID eq 6544"
Get-Process splunkd | Select-Object Id,Path | Format-List
```

| PID وقت الفحص | ما ظهر | التفسير |
|---|---|---|
| `5684` | `C:\Program Files\Splunk\bin\splunkd.exe` | عملية Enterprise التي استمعت على 8000 و8089 ثم 9997 |
| `19260` | نفس مسار Enterprise | عملية أخرى من نفس التثبيت |
| `6544` | `C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe` | Forwarder مستقل على الجهاز الرئيسي |

كان هذا السطر سبب الالتباس الأول.

```text
Local Address          Foreign Address       State      PID
192.168.100.24:49309   192.168.100.3:9997    SYN_SENT   6544
```

رقم `9997` ظهر تحت **Foreign Address**. كان الـ Forwarder القديم يحاول الاتصال بجهاز آخر ولم يكتمل الاتصال وقت اللقطة. المطلوب أن يظهر `9997` تحت **Local Address** بحالة `LISTENING`. أرقام PID مؤقتة، لذلك أعيد فحصها بعد كل تشغيل.

### فحص إضافي للخدمات عند الحاجة

```powershell
Get-CimInstance Win32_Service |
    Where-Object Name -like '*splunk*' |
    Select-Object Name,State,StartMode,ProcessId,PathName
```

اقتُرح إيقاف الـ Forwarder القديم وتعطيله على الجهاز الرئيسي إذا لم تعد له وظيفة. لا توجد نتيجة تثبت تنفيذ ذلك. قبل أي تغيير أراجع مهمته ووجهاته، لأن إيقافه يقطع ما يرسله. لا أوقف خدمة `SplunkForwarder` على `DC-01`.

<a id="receiver"></a>

## 4. تفعيل الاستقبال وضبط Windows Firewall

### إعداد Receiver من Splunk Web

1. فتحت [Splunk Web](http://localhost:8000) على الجهاز الرئيسي.
2. دخلت `Settings → Forwarding and receiving`.
3. فتحت في البداية `Forward data`، وهي صفحة إرسال البيانات إلى وجهة أخرى. رجعت إلى الصفحة السابقة.
4. من القسم السفلي `Receive data` اخترت `+ Add new` بجانب `Configure receiving`. يمكن أيضًا فتح `Configure receiving → New Receiving Port`.
5. أدخلت `9997` وضغطت `Save`. ظهرت رسالة `Successfully saved "9997"` والحالة `Enabled`.

```powershell
netstat -ano | findstr :9997
```

```text
TCP    0.0.0.0:9997    0.0.0.0:0    LISTENING    5684
```

يعني `0.0.0.0` أن العملية تستمع على جميع واجهات IPv4. بقي التأكد من سماح الجدار الناري بالاتصال من شبكة اللاب.

<details>
<summary>بديل CLI عند تجهيز تثبيت جديد فقط</summary>

```powershell
& "C:\Program Files\Splunk\bin\splunk.exe" enable listen 9997
```

استخدمت الواجهة في هذه التجربة. يكفي إعداد واحد لكل منفذ استقبال.

</details>

### قاعدة Firewall التي أنشأتها على الجهاز الرئيسي

نفذت الأمر مرة واحدة بصلاحية Administrator.

```powershell
New-NetFirewallRule -DisplayName "Splunk VMware Lab" `
    -Direction Inbound -Protocol TCP -LocalPort 9997 `
    -RemoteAddress 192.168.121.0/24 -Action Allow
```

رجعت القاعدة بحالة `Enabled=True` و`PrimaryStatus=OK` و`Profile=Any`. تنطبق هذه القاعدة على عناوين المصدر ضمن شبكة اللاب في جميع ملفات تعريف الشبكة. قد توجد قواعد أخرى أوسع، لذلك أراجعها قبل اعتبار الوصول محصورًا.

```powershell
Get-NetFirewallRule -DisplayName "Splunk VMware Lab" | Get-NetFirewallPortFilter
Get-NetFirewallRule -DisplayName "Splunk VMware Lab" | Get-NetFirewallAddressFilter
```

### اختبار المسار من داخل DC-01

```powershell
Test-NetConnection 192.168.121.1 -Port 9997
```

```text
RemoteAddress    : 192.168.121.1
RemotePort       : 9997
InterfaceAlias   : Ethernet0
SourceAddress    : 192.168.121.157
TcpTestSucceeded : True
```

نجح اختبار الشبكة قبل تثبيت الـ Agent. لم أحتج إلى فتح منفذ على الراوتر أو استخدام Public IP.

<a id="install"></a>

## 5. تنزيل Splunk Universal Forwarder وتثبيته

### مشكلة النسخ واللصق داخل VMware

تعذّر لصق الأوامر داخل Windows Server. فحصت الخدمة داخل الـ VM.

```powershell
Get-Service VMTools
```

```text
Cannot find any service with service name 'VMTools'.
```

لم يجد Windows الخدمة بهذا الاسم. من خطوات المعالجة المقترحة تثبيت VMware Tools من قائمة `VM → Install VMware Tools`، ثم تشغيل المثبت من محرك الأقراص الافتراضي وإعادة التشغيل عند الطلب. يمكن مراجعة `Settings → Options → Guest Isolation` إذا كان نقل الحافظة مناسبًا لدرجة عزل اللاب. لم أوثّق تثبيت Tools أو نجاح النسخ واللصق لاحقًا. أتجنب مشاركة الحافظة مع أجهزة غير موثوقة.

### تحميل Windows x64 MSI

استخدمت Windows PowerShell داخل السيرفر لتحميل الإصدار `10.2.11`. هذا رابط الإصدار المستخدم وقت التجربة. عند إعداد جهاز جديد أراجع [صفحة التنزيل الرسمية](https://www.splunk.com/en_us/download/universal-forwarder.html) وتوافق الإصدار مع الـ Indexer.

```powershell
$url = 'https://download.splunk.com/products/universalforwarder/releases/10.2.11/windows/splunkforwarder-10.2.11-3888ceec1c1c-windows-x64.msi'
$msi = "$env:USERPROFILE\Desktop\splunk.msi"
Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing
```

`iwr` اختصار للأمر `Invoke-WebRequest`. ظهر شريط `Writing web request` وزاد العداد من 83,288,104 إلى 114,858,364 بايت. كان الخطأ الأحمر السابق يخص VMTools. عند ظهور `Select` في عنوان النافذة أضغط `Esc` للخروج من وضع التحديد ثم أنتظر عودة مؤشر PowerShell دون خطأ.

**فحص موصى به قبل تشغيل أي نسخة جديدة** — أتأكد من التوقيع والناشر قبل فتح الملف. هذا فحص إضافي لم تُسجّل نتيجته في الجلسة الأصلية.

```powershell
Get-AuthenticodeSignature $msi | Select-Object Status,SignerCertificate
```

بعد التحقق من صحة الملف أفتحه من سطح المكتب أو بالأمر التالي في نفس الجلسة.

```powershell
Start-Process $msi
```

### خيارات UniversalForwarder Setup

| الشاشة | الاختيار أو التوجيه | السبب |
|---|---|---|
| نوع التثبيت | On-premises ثم Customize Options | المستقبل هو الجهاز الرئيسي داخل اللاب |
| Installation Path | المسار الافتراضي المقترح | يسهل العثور على ملفات الإعداد والسجلات |
| Service Account | Local System، كما ظهر في الصورة | توصي Splunk بهذا الخيار عند التثبيت عبر الواجهة على Domain Controller لتفادي مشكلات المدخلات. الحساب واسع الصلاحيات |
| Windows Event Logs | Application وSecurity وSystem وForwarded Events وSetup | اخترت القنوات الخمس. قد لا توجد أحداث في كل قناة |
| Active Directory Monitoring | ظهر Enable AD monitoring محددًا | يحتاج التأكد من وصول بيانات AD بشكل مستقل |
| Performance Monitor | كانت CPU وMemory وDisk وNetwork محددة أولًا | أوصيت بإلغاء الأربعة لتقليل الحجم. الحالة النهائية غير موثقة |
| Path to monitor | تركه فارغًا | لم أحتج ملفًا أو مجلدًا إضافيًا |
| حساب إدارة الـ Forwarder | حساب خاص عند طلبه | منفصل عن حساب الدومين وإدارة Splunk Web |
| Deployment Server | ترك الحقلين فارغين | لم أستخدم إدارة مركزية لتوزيع الإعدادات |
| Receiving Indexer | `192.168.121.1` في الحقل الأيسر و`9997` في الأيمن | وجهة إرسال الأحداث |
| Finish | Next ثم Install | تشغيل الـ Forwarder على السيرفر |

اختيار `Forwarded Events Log` يقرأ قناة Windows المسماة ForwardedEvents. تجميع أحداث أجهزة أخرى فيها يحتاج إعداد Windows Event Forwarding بشكل مستقل. كذلك لا يثبت اختيار `Enable AD monitoring` وصول بيانات تغييرات الدليل.

<a id="proof"></a>

## 6. إثبات الاتصال ووصول السجلات

### الدليل الأول — اتصال مستمر من السيرفر

شغّلت `netstat` داخل السيرفر. يمكن اختصار النتيجة كالتالي.

```powershell
netstat -ano | findstr :9997
```

```text
Local Address           Foreign Address      State
192.168.121.157:52337   192.168.121.1:9997    TIME_WAIT
192.168.121.157:52345   192.168.121.1:9997    ESTABLISHED
```

`TIME_WAIT` تخص جلسة أُغلقت. السطر الثاني يبيّن جلسة TCP قائمة. `52345` منفذ مصدر مؤقت يختاره Windows ولا أضيفه إلى إعدادات Splunk.

### الدليل الثاني — سجل الاستهلاك على الجهاز الرئيسي

عند تعطل البحث، قرأت ملف Splunk المحلي لمعرفة ما فُهرس من السيرفر.

```powershell
Get-Content "C:\Program Files\Splunk\var\log\splunk\license_usage.log" -Tail 500 |
    Select-String "DC-01"
```

| الحقل | المعنى في النتيجة |
|---|---|
| `type=Usage` | تسجيل حجم استهلاك البيانات |
| `h="DC-01"` | الجهاز المنسوبة إليه البيانات |
| `s` و`st` | Source وSourcetype |
| `idx` | الفهرس المسجل في سطر الاستهلاك |
| `b` | حجم البيانات المحسوبة بالبايت، وليس عدد الأحداث |
| `pool` | مجموعة الترخيص المرتبطة بالاستهلاك |

**مقتطف مختصر من النتيجة** — احتفظت بالحقول المهمة وحذفت المعرّفات الداخلية. الأوقات حسب سجل الجهاز الرئيسي `+0300` في 12 ديسمبر 2026.

```text
04:04:45  WinEventLog:Setup        DC-01  auto_generated_pool_download-trial
04:05:46  WinEventLog:Application  DC-01  auto_generated_pool_download-trial
04:05:46  WinEventLog:Security     DC-01  auto_generated_pool_download-trial
04:05:46  WinEventLog:System       DC-01  auto_generated_pool_download-trial
04:21:56  WinEventLog:Security     DC-01  auto_generated_pool_free  b=40576
```

أهم سطر هو الأخير. سجّل Splunk استهلاك **40,576 بايت** من Security تحت مجموعة Free بعد التحويل. لم نتحقق بعد من استمرار كل قناة بعد التحويل أو من إمكانية عرض تفاصيل الأحداث عبر البحث.

<a id="license"></a>

## 7. مشكلة الترخيص وتسلسل المحاولات

### البحث الأول

فتحت [Search & Reporting](http://localhost:8000/en-US/app/search/search) من `Apps → Search & Reporting → Search`. جربت `Today` ثم `Last 24 hours`.

```spl
index=* | stats count by host sourcetype
```

فشلت مهمة البحث بهذه الرسالة.

```text
Error in 'tstats' command: Your Splunk license expired or you have exceeded your license limit too many times.
```

ظهور `tstats` في الخطأ رغم كتابة `stats` لا يعني أن تغيير الاستعلام سيزيل قيد الترخيص. فشل المهمة يختلف عن نجاح البحث مع صفر نتائج.

### الحالة قبل التحويل

من `Settings → Licensing` ظهرت التفاصيل التالية.

| الخاصية | القيمة |
|---|---|
| License group | Trial |
| Indexer name | OSAMA |
| License expiration | 9 يوليو 2024، 01:27:07 صباحًا |
| Licensed daily volume | 0 MB |
| Volume used today | 7 MB وقت اللقطة |
| Warning count | 6 |
| Permanent pool quota overage warnings | 168 وقت اللقطة |

رغم أن البيانات المسجلة وقتها كانت 7 MB، كانت حصة التجربة المنتهية صفرًا. عدد رسائل التجاوز التاريخية يختلف عن عدد التحذيرات النشطة. ظهر 169 سجل `pool_over_quota` في تصدير CLI لاحق قبل التحويل، ثم 168 في ملخص ما بعد التحويل. هذه أرقام لقطات مختلفة.

### المحاولة الأولى — Splunk Web

1. من `Settings → Licensing → Change license group` اخترت `Free license` ثم `Save`.
2. ظهرت `Restart Required` ورسالة تفيد بحفظ التغيير وضرورة إعادة تشغيل Splunk.
3. بقي البحث محظورًا. أظهر فحص CLI التالي أن `Trial` ما زال نشطًا و`Free` غير نشط في تلك اللحظة. لم يتضح سبب عدم تطبيق التغيير الأول.

```powershell
$cli = "C:\Program Files\Splunk\bin\splunk.exe"
& $cli list licenser-groups
& $cli list licenser-messages
```

الأمر الأول يعرض حالة المجموعات. الثاني يعرض رسائل الترخيص وقد يكون طويلًا. عند طلب بيانات الدخول أستخدم حساب Splunk محليًا ولا أضع كلمة المرور داخل الأمر أو المستودع.

### المحاولة الثانية — CLI ثم إعادة تشغيل Splunkd

> [!CAUTION]
> الأوامر التالية توثّق تغييرًا تم بالفعل. لا أعيدها إذا كانت Free نشطة. التحويل يزيل المصادقة وإدارة المستخدمين والتنبيهات الآلية، ولا يتيح العودة إلى نفس الفترة التجريبية. أحصر الوصول الإداري قبل تطبيقه على أي جهاز جديد.

```powershell
& "C:\Program Files\Splunk\bin\splunk.exe" edit licenser-groups -name "Free" -is_active "1"
```

```text
The licenser-groups object has been edited.
You need to restart the Splunk Server (splunkd) for your changes to take effect.
```

بعد نجاح الأمر شغّلت على الجهاز الرئيسي بصلاحية Administrator ما يلي.

```powershell
Restart-Service Splunkd
```

بدا الأمر ساكنًا أثناء الانتظار. يمكن متابعة حالة الخدمة من نافذة ثانية باستخدام `Get-Service Splunkd`. تعني `StopPending` و`StartPending` أن الانتقال ما زال جاريًا. بعد التشغيل أعدت فحص المجموعات.

```powershell
& "C:\Program Files\Splunk\bin\splunk.exe" list licenser-groups
```

```text
Free
    is_active:1
    stack_ids:
        free
```

**نجح تغيير المجموعة واستمر حظر البحث.** لم أحتج إلى إعادة تثبيت الـ Agent أو فتح منفذ آخر. ظهر أيضًا تحذير `Server Certificate Hostname Validation is disabled` يخص تحقق CLI من اسم الخادم في الشهادة. أفصل مراجعته عن تشخيص الترخيص.

### ما الذي أبقى البحث محظورًا؟

```powershell
$cli = "C:\Program Files\Splunk\bin\splunk.exe"
& $cli list licenser-messages |
    Select-String "category|stack_id" |
    Group-Object | Select-Object Count,Name

& $cli list licenser-messages |
    Select-String "stack_id:free" -Context 9,0
```

ظهر سطران من نوع `stack_id:free`. قراءة وصف كل رسالة هي التي وضّحت عدد التحذيرات.

| Category | المعنى |
|---|---|
| `pool_violated_peer_count` | يوجد Peer واحد في حالة مخالفة |
| `pool_warning_count` | يظهر على الـ Peer ستة تحذيرات |

توقف Splunk Free البحث عند ثلاثة تحذيرات أو أكثر خلال نافذة متحركة من 30 يومًا، وتستمر الفهرسة. الحد اليومي 500 MB. لا توفر Splunk رخصة Reset لهذه الفئة. بعد التحويل بقي العداد عند ستة، ولا يوجد دليل على ستة تجاوزات جديدة لحصة 500 MB. لا يمكن تحديد يوم عودة البحث بدقة من عدد الرسائل وحده.

راجع [About Splunk Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free) و[About license violations](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/manage-splunk-licenses/about-license-violations).

<a id="followup"></a>

## 8. الخيارات التي ناقشتها وما قررت فعله

| الخيار | قراري |
|---|---|
| الاحتفاظ بالتثبيت الحالي | أبقيت اللاب شغالًا وراقبت وصول البيانات محليًا. أتابع `Usage report` والحصة اليومية |
| حذف Splunk أو تنزيله بإيميل آخر | لم أنفذ ذلك. لا يضمن الحصول على حق تجريبي جديد وقد أفقد البيانات عند الحذف |
| طلب Evaluation License | أرسلت الإيميل وأنتظر رد Splunk |
| Developer License | خيار لتطوير تطبيقات Splunk وفق شروط البرنامج. التدريب وحده لا يثبت الأهلية |
| Splunk Cloud Trial | خيار مستقل للتدريب إذا كان متاحًا للحساب. لا ينقل بيانات التثبيت المحلي تلقائيًا. لا أرفع سجلات حساسة |
| Wazuh | بديل ناقشته ولم أنشره في هذه الجلسة بسبب موارد الجهاز |
| Event Viewer وPowerShell | أستطيع متابعة أحداث Windows محليًا أثناء انتظار عودة البحث |

<details>
<summary>نموذج المراسلة الذي جهزته لطلب رخصة تقييم</summary>

**إلى** — [sales@splunk.com](mailto:sales@splunk.com)

**Subject** — Request for Splunk Enterprise Evaluation License – Personal SOC Home Lab

> Dear Splunk Team,
>
> I am a cybersecurity graduate from Saudi Arabia currently building a personal SOC and Active Directory home lab.
>
> My previous Splunk Enterprise trial expired in 2024, and I would like to request a new evaluation license for educational and non-commercial purposes.
>
> My goal is to practice log analysis, threat detection, incident investigation, and security monitoring.
>
> I would greatly appreciate your support in providing a new evaluation license or recommending a suitable educational license.
>
> Best regards,  
> Osama Aljohani  
> Saudi Arabia

جهزت هذا النص للمراسلة وأرسلت طلبًا. لا يتضمن المرجع تأكيدًا بأن النص المرسل مطابق حرفيًا، ولا يوجد رد موثّق حتى تاريخ الجلسة.

</details>

### عند وصول الرد

- [ ] التأكد من نوع الترخيص وصلاحية الاستخدام في اللاب وتاريخ الانتهاء والحصة.
- [ ] إذا وصل ملف صالح لهذا التثبيت، اتباع تعليمات Splunk من `Settings → Licensing → Add license` ومراجعة المجموعة المطلوبة.
- [ ] إعادة تشغيل الخدمة إذا طلبت الواجهة ذلك، ثم التحقق من `is_active` و`Warning count`.
- [ ] إعادة اختبار البحث على حدث حديث من DC-01 وتسجيل النتيجة.
- [ ] إبقاء ملفات الرخصة وبيانات الحساب ومحتوى السجلات الحساسة خارج GitHub.

### متابعة التحليل محليًا أثناء الانتظار

من داخل السيرفر أفتح `eventvwr.msc → Windows Logs → Security`، أو أعرض آخر 20 حدثًا لتسجيل الدخول باستخدام PowerShell بصلاحيات تسمح بقراءة Security.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 20 |
    Select-Object TimeCreated,Id,MachineName,Message
```

أقارن وقت الحدث واسم الجهاز مع ما يصل لاحقًا إلى Splunk، وأراعي اختلاف المنطقة الزمنية بين الجهازين. سجل الاستهلاك يبين الحجم ولا يعرض رسالة الحدث نفسها.

<a id="spl"></a>

## 9. استعلامات SPL مرجعية

أشغّل كل استعلام في شريط Search على الجهاز الرئيسي. أبدأ بآخر 24 ساعة، ثم أضيّق الفترة إلى آخر 15 دقيقة عند التأكد من وصول أحداث جديدة. لم ينجح اختبار بحث بيانات اللاب قبل نهاية الجلسة، لذا هذه استعلامات للتحقق عند عودة البحث.

### اكتشاف أسماء الأجهزة والمصادر

```spl
index=* | stats count latest(_time) as last_event by host source sourcetype
| convert ctime(last_event)
| sort - count
```

إذا ظهر اسم كامل مثل `DC-01.cyber.local` أستخدم القيمة الظاهرة أو أبحث بالبادئة `DC-01*`.

### قراءة آخر الأحداث الخام

```spl
index=* host="DC-01*"
| head 20
| table _time host source sourcetype _raw
```

### مراجعة Security وتوزيع Event IDs

```spl
index=* host="DC-01*" source="WinEventLog:Security"
| stats count by EventCode
| sort - count
```

إذا ظهرت الأحداث الخام ولم يظهر جدول، أفحص حقول الحدث. قد يختلف اسم الحقل أو شكل المصدر عند استخدام XML أو استخراج مختلف للحقول.

### مقارنة تسجيل الدخول الناجح والفاشل

```spl
index=* host="DC-01*" (EventCode=4624 OR EventCode=4625)
| table _time host EventCode Account_Name TargetUserName Logon_Type IpAddress
```

`4624` يعني نجاح تسجيل الدخول و`4625` يعني فشله. أراجع الحدث الخام قبل الاعتماد على أسماء الحقول، فهي قد تختلف بين الإعدادات.

### تشخيص اتصالات الـ Forwarder من سجلات Splunk الداخلية

```spl
index=_internal source=*metrics.log group=tcpin_connections
| stats sum(kb) as received_kb by hostname sourceIp
```

هذا فحص مساعد إذا كان البحث الداخلي متاحًا. في حال غياب النتائج أراجع ملف `metrics.log` على الجهاز الرئيسي وأتحقق من الحقول الفعلية. المرجع الذي أثبت وصول بيانات Windows في تجربتي كان `license_usage.log`.

<a id="next"></a>

## 10. دليل الأعطال والتوسعة

| العرض | أول شيء أفحصه | القرار |
|---|---|---|
| يظهر `9997` في Foreign Address فقط على الجهاز الرئيسي | اتجاه الاتصال والعملية المالكة | أراجع Receive data وربط البورت المحلي |
| `TcpTestSucceeded=False` | عنوان VMnet8 وعنوان السيرفر وListening ونطاق القاعدة | أصلح المرحلة المتعطلة قبل تغيير إعدادات الـ Agent |
| الاختبار ناجح ولا توجد جلسة مستمرة | خدمة SplunkForwarder وReceiving Indexer | أراجع سجل الـ Forwarder أدناه |
| توجد جلسة ولا توجد سجلات حديثة | مصادر الإدخال واسم المضيف ووقت آخر حدث | أفحص Event Viewer وملف الاستهلاك قبل افتراض وجود مشكلة شبكة |
| `Search job failed` مع خطأ ترخيص | المجموعة النشطة وعداد التحذيرات | أراجع الترخيص وأحتفظ بإعدادات الربط |
| البحث نجح مع صفر أحداث | الفترة الزمنية واسم الجهاز وSource وIndex | أبدأ باستعلام عام ثم أضيّق الفلاتر |

**مسارات فحص إضافية على DC-01** عند استخدام مسار التثبيت الافتراضي. هذه أوامر مرجعية لم تُسجّل مخرجاتها في الجلسة.

```powershell
$uf = 'C:\Program Files\SplunkUniversalForwarder'
Get-Content "$uf\var\log\splunk\splunkd.log" -Tail 100
& "$uf\bin\splunk.exe" list forward-server
& "$uf\bin\splunk.exe" btool inputs list --debug
```

أتحقق من ظهور `192.168.121.1:9997` ضمن الوجهات النشطة ومن القنوات المفعلة. لا أنشر مخرجات التشخيص الخام قبل مراجعتها.

### إضافة أجهزة جديدة

على جهاز آخر في نفس VMnet8 مثل `WIN10-01`، أختبر الوصول أولًا وأثبت Universal Forwarder عليه وأستخدم نفس الوجهة. لا يحتاج كل جهاز بورت استقبال مستقل. إذا استخدمت جهازًا من شبكة المنزل، أراجع عنوان Ethernet وسياسة Firewall لأن القاعدة الحالية تخص `192.168.121.0/24`. أراقب إجمالي استهلاك كل الأجهزة.

### ما بقي في خطة اللاب

- [x] تفعيل Receiver وتأكيد اتصال TCP.
- [x] توثيق فهرسة سجلات Windows من DC-01.
- [x] تأكيد تفعيل Free عبر CLI وإرسال طلب ترخيص.
- [ ] التحقق من حصر إدارة Splunk محليًا ومراجعة TLS.
- [ ] اختبار نجاح SPL بعد زوال الحظر.
- [ ] فحص وصول بيانات Active Directory Monitoring بصورة مستقلة.
- [ ] تثبيت Sysmon ومراجعة PowerShell Script Block Logging قبل جمع القنوات الإضافية.
- [ ] قياس حجم البيانات قبل التوسع وبناء Dashboard لمراقبة تسجيل الدخول وتغييرات المجموعات.

<details>
<summary>قنوات إضافية مقترحة للمستقبل فقط</summary>

بعد تجهيز Sysmon وسياسة PowerShell والتأكد من ظهور الأحداث محليًا، أراجع إعدادات `inputs.conf` الفعالة قبل إضافة أي مقطع لتفادي التكرار. المسار المحلي المقترح هو `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`.

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
```

جمع القناة وحده لا يثبت Sysmon أو يفعّل Script Block Logging. بعد مراجعة التعديل وحفظ نسخة من الإعداد السابق، أعيد تشغيل خدمة `SplunkForwarder` داخل الجهاز الوهمي وأتحقق من وصول أحداث جديدة. أراجع محتوى السجلات قبل مشاركتها فقد تتضمن بيانات حساسة.

</details>

## 11. روابط رسمية للرجوع إليها

- [إعداد Receiver في Splunk Enterprise](https://help.splunk.com/?resourceId=Splunk_Forwarding_Enableareceiver)
- [تثبيت Universal Forwarder على Windows وحساب الخدمة](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/universal-forwarder-manual/10.6/install-the-universal-forwarder/install-a-windows-universal-forwarder)
- [الإصدارات السابقة للـ Forwarder](https://www.splunk.com/en_us/download/previous-releases-universal-forwarder.html)
- [إدارة الترخيص من CLI](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/9.3/manage-splunk-licenses/manage-licenses-from-the-cli)
- [استكشاف مشاكل License Usage Report](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/license-usage-report-view/troubleshoot-the-license-usage-report-view)
- [التواصل مع Splunk Sales](https://www.splunk.com/en_us/talk-to-sales.html) · [Developer License](https://dev.splunk.com/enterprise/dev_license/) · [Cloud Trial](https://www.splunk.com/en_us/download/splunk-cloud.html)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)


o
import telebot
import os
import hashlib
import subprocess
import xmltodict
import re
import shutil
import requests
from yaml import load as yaml_load, Loader as yaml_loader

# ==========================================
# تنظیمات (توکن خودت را اینجا بگذار)
# ==========================================
TOKEN = 'echo "TOKEN=9290165597:AAFppXMm5ptKZCTyNEmciH4rG_rmtLbMYh4 .env'
VT_API_KEY = 'کلید_API_ویروس_توتال_رو_اینجا_بذار' # اگر نداری، همینطور بگذار

bot = telebot.TeleBot(TOKEN)
BASE_DIR = os.getcwd()

# الگوهای رایج برای پیدا کردن کلیدهای API
SECRET_PATTERNS = {
    'Google API': r'AIza[0-9A-Za-z\-_]{35}',
    'Firebase URL': r'https://[a-z0-9-]+\.firebaseio\.com',
    'AWS Key': r'AKIA[0-9A-Z]{16}',
    'Stripe Key': r'sk_live_[0-9a-zA-Z]{24}',
}

# ==========================================
# کلاس تحلیل‌گر APK
# ==========================================
class APKParse:
    def __init__(self, apk_path, output_path):
        self.apk_path = apk_path
        self.output_path = output_path
        self.bundle_id = None
        self.version_string = None
        self.version_code = None
        self.checksum_sha1 = None
        self.checksum_sha256 = None
        self.permissions = []
        self.urls = set()
        self.secrets = set()
        self.vt_result = "بررسی نشده"

    def read_yaml(self):
        path = self.output_path + '/apktool.yml'
        with open(path) as file:
            yaml_content = file.readlines()
        if yaml_content and yaml_content[0].startswith('!!brut.androlib'):
            del yaml_content[0]
        return yaml_load('\n'.join(yaml_content), yaml_loader)

    def read_xml(self):
        path = self.output_path + '/AndroidManifest.xml'
        with open(path) as file:
            return xmltodict.parse(file.read())

    def extract_information(self):
        try:
            yaml_data = self.read_yaml()
            xml_data = self.read_xml()
            version_info = yaml_data.get('versionInfo', {})
            self.version_code = version_info.get('versionCode', '?')
            self.version_string = version_info.get('versionName', '?')
            self.bundle_id = xml_data['manifest'].get('@package', '?')

            perms = xml_data['manifest'].get('uses-permission', [])
            if isinstance(perms, dict): perms = [perms]
            for p in perms:
                name = p.get('@android:name', '')
                if name: self.permissions.append(name.replace('android.permission.', ''))
        except Exception:
            pass

    def find_urls_and_secrets(self):
        url_pattern = re.compile(r'https?://[^\s"\'<>]+')
        for root, _, files in os.walk(self.output_path):
            for file in files:
                if file.endswith(('.xml', '.html', '.smali', '.json')):
                    try:
                        with open(os.path.join(root, file), errors='ignore') as f:
                            content = f.read()
                            for m in url_pattern.findall(content):
                                self.urls.add(m)
                            for name, pattern in SECRET_PATTERNS.items():
                                for match in re.findall(pattern, content):
                                    self.secrets.add(f"{name}: {match}")
                    except Exception:
                        pass

    def check_virustotal(self):
        if not VT_API_KEY or VT_API_KEY.startswith('کلید_API'):
            self.vt_result = "کلید API تنظیم نشده است."
            return
        url = f"https://www.virustotal.com/api/v3/files/{self.checksum_sha256}" # استفاده از SHA-256
        try:
            response = requests.get(url, headers={"x-apikey": VT_API_KEY})
            if response.status_code == 200:
                stats = response.json()['data']['attributes']['last_analysis_stats']
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())
                if malicious > 0:
                    self.vt_result = f"⚠️ خطر! {malicious} از {total} آنتی‌ویروس آن را مخرب دانسته‌اند."
                else:
                    self.vt_result = f"✅ پاک! هیچ‌کدام از {total} آنتی‌ویروس آن را مخرب نمی‌دانند."
            elif response.status_code == 404:
                self.vt_result = "ℹ️ این فایل در دیتابیس VirusTotal یافت نشد (جدید است)."
            else:
                self.vt_result = "❌ خطا در VirusTotal."
        except Exception:
            self.vt_result = "❌ خطای شبکه در ارتباط با VirusTotal."

    def generate_checksums(self):
        ch_sha1 = hashlib.sha1()
        ch_sha256 = hashlib.sha256()
        with open(self.apk_path, 'rb') as f:
            for chunk in iter(lambda: f.read(63536), b''):
                ch_sha1.update(chunk)
                ch_sha256.update(chunk)
        self.checksum_sha1 = ch_sha1.hexdigest()
        self.checksum_sha256 = ch_sha256.hexdigest()

    def work(self):
        subprocess.run(['apktool', 'd', self.apk_path, '-o', self.output_path, '-f'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.extract_information()
        self.find_urls_and_secrets()
        self.generate_checksums()
        self.check_virustotal()


# ==========================================
# کلاس تحلیل‌گر TXT
# ==========================================
class TXTParse:
    def __init__(self, txt_path):
        self.txt_path = txt_path
        self.content = ""
        self.urls = set()
        self.secrets = set()
        self.suspicious_commands = set()

    def read_file(self):
        try:
            with open(self.txt_path, 'r', encoding='utf-8', errors='ignore') as f:
                self.content = f.read()
        except Exception:
            pass

    def analyze(self):
        self.read_file()
        
        url_pattern = re.compile(r'https?://[^\s"\'<>]+')
        for m in url_pattern.findall(self.content):
            self.urls.add(m)
            
        for name, pattern in SECRET_PATTERNS.items():
            for match in re.findall(pattern, self.content):
                self.secrets.add(f"{name}: {match}")
                
        suspicious_patterns = [
            r'powershell\s+-e', r'Invoke-WebRequest', r'wget\s+http', 
            r'curl\s+http', r'bash\s+-i', r'nc\s+-e', r'/bin/sh',
            r'eval\(', r'base64_decode'
        ]
        for pat in suspicious_patterns:
            if re.search(pat, self.content, re.IGNORECASE):
                self.suspicious_commands.add(pat)


# ==========================================
# مدیریت ربات تلگرام
# ==========================================
@bot.message_handler(commands=['start', 'help'])
def start(msg):
    text = (
        "👋 سلام!\n\n"
        "من یک ربات تحلیل‌گر فایل هستم.\n"
        "می‌توانید فایل‌های **APK** یا **TXT** برای من بفرستید:\n\n"
        "📱 **برای APK:**\n"
        "• اطلاعات پکیج و نسخه\n"
        "• اسکن با ۷۰ آنتی‌ویروس (VirusTotal)\n"
        "• مجوزهای خطرناک و تشخیص جاسوس‌افزار\n"
        "• هش SHA-1 و SHA-256\n\n"
        "📄 **برای TXT:**\n"
        "• استخراج لینک‌های موجود\n"
        "• پیدا کردن کلیدهای API و رمزها\n"
        "• تشخیص دستورات مخرب (مثل PowerShell یا Curl)\n\n"
        "⚠️ محدودیت: فایل‌ها باید زیر ۲۰ مگابایت باشند."
    )
    bot.reply_to(msg, text, parse_mode='Markdown')

@bot.message_handler(content_types=['document'])
def handle_file(msg):
    filename = msg.document.file_name or ''
    filename_lower = filename.lower()
    
    if not (filename_lower.endswith('.apk') or filename_lower.endswith('.txt')):
        bot.reply_to(msg, "❌ لطفاً فقط فایل‌های APK یا TXT بفرستید.")
        return

    if msg.document.file_size > 20 * 1024 * 1024:
        bot.reply_to(msg, "❌ فایل بزرگتر از ۲۰ مگابایت است.")
        return

    bot.reply_to(msg, "⏳ در حال دریافت فایل...")
    try:
        file_info = bot.get_file(msg.document.file_id)
        downloaded = bot.download_file(file_info.file_path)
    except Exception as e:
        bot.reply_to(msg, f"❌ خطا در دریافت فایل از تلگرام. (فیلترشکن خود را بررسی کنید)")
        return

    user_dir = os.path.join(BASE_DIR, f'work_{msg.from_user.id}')
    os.makedirs(user_dir, exist_ok=True)
    file_path = os.path.join(user_dir, filename)

    with open(file_path, 'wb') as f:
        f.write(downloaded)

    try:
        # ---------------- پردازش APK ----------------
        if filename_lower.endswith('.apk'):
            bot.reply_to(msg, "🔍 در حال تحلیل فایل APK... (کمی صبر کنید)")
            out_path = os.path.join(user_dir, 'parsed')
            parser = APKParse(file_path, out_path)
            parser.work()

            result = (
                f"📦 **Package:** `{parser.bundle_id}`\n"
                f"🔢 **Version:** {parser.version_string} (Code: {parser.version_code})\n"
                f"🔑 **SHA-1:** `{parser.checksum_sha1}`\n"
                f"🔑 **SHA-256:** `{parser.checksum_sha256}`\n"
                f"🛡 **VirusTotal:** {parser.vt_result}\n\n"
            )

            dangerous = {'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS', 'READ_CONTACTS', 'WRITE_CONTACTS', 'CAMERA', 'RECORD_AUDIO', 'SYSTEM_ALERT_WINDOW', 'RECEIVE_BOOT_COMPLETED', 'READ_CALL_LOG', 'WRITE_CALL_LOG', 'CALL_PHONE', 'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION'}
            bad_perms = [p for p in parser.permissions if p.split('.')[-1] in dangerous]

            is_spyware = False
            spy_flags = []
            if 'CAMERA' in [p.split('.')[-1] for p in parser.permissions]: spy_flags.append("دوربین")
            if 'RECORD_AUDIO' in [p.split('.')[-1] for p in parser.permissions]: spy_flags.append("میکروفون")
            if 'SYSTEM_ALERT_WINDOW' in [p.split('.')[-1] for p in parser.permissions]: spy_flags.append("نمایش پنجره مخفی")
            if 'INTERNET' in [p.split('.')[-1] for p in parser.permissions] and len(spy_flags) > 0:
                is_spyware = True

            if is_spyware:
                result = f"🚨 **هشدار! این فایل احتمالاً جاسوس‌افزار است!** 🚨\n\n" + result
                result += "\n**دلایل مشکوک بودن:**\n"
                for flag in spy_flags: result += f"• {flag}\n"

            if bad_perms:
                result += f"\n⚠️ **مجوزهای خطرناک ({len(bad_perms)}):**\n"
                for p in bad_perms: result += f"• `{p}`\n"

            if parser.secrets:
                result += f"\n🚨 **کلیدهای API پنهان ({len(parser.secrets)}):**\n"
                for s in list(parser.secrets)[:5]: result += f"• `{s}`\n"

            result += f"\n🔐 **کل مجوزها:** {len(parser.permissions)}\n"
            result += f"🌐 **لینک‌های یافت شده:** {len(parser.urls)}"
            
        # ---------------- پردازش TXT ----------------
        elif filename_lower.endswith('.txt'):
            bot.reply_to(msg, "📄 در حال تحلیل فایل متنی...")
            txt_parser = TXTParse(file_path)
            txt_parser.analyze()

            result = f"📄 **تحلیل فایل متنی:** `{filename}`\n\n"
            
            if txt_parser.suspicious_commands:
                result += f"🚨 **دستورات مخرب یافت شد!** (احتمال بدافزار)\n"
                for cmd in txt_parser.suspicious_commands:
                    result += f"• `{cmd}`\n"
                result += "\n"
                
            if txt_parser.secrets:
                result += f"🚨 **کلیدهای API پنهان ({len(txt_parser.secrets)}):**\n"
                for s in list(txt_parser.secrets)[:5]:
                    result += f"• `{s}`\n"
                result += "\n"

            if txt_parser.urls:
                result += f"🌐 **لینک‌های یافت شده ({len(txt_parser.urls)}):**\n"
                for u in list(txt_parser.urls)[:10]:
                    result += f"• `{u[:60]}`\n"
                result += "\n"

            if not txt_parser.suspicious_commands and not txt_parser.secrets and not txt_parser.urls:
                result += "✅ هیچ مورد مشکوکی (لینک، کلید API یا دستور مخرب) در این فایل پیدا نشد.\n"
                result += "*(این فایل از نظر تحلیل متنی پاک به نظر می‌رسد).*"

        if len(result) > 4000:
            result = result[:4000] + "\n..."

        bot.send_message(msg.chat.id, result, parse_mode='Markdown')

    except Exception as e:
        bot.reply_to(msg, f"❌ خطا در تحلیل: {e}")
    finally:
        shutil.rmtree(user_dir, ignore_errors=True)

print("🤖 ربات تحلیل‌گر پیشرفته (APK + TXT + SHA-256) روشن شد...")
bot.infinity_polling()

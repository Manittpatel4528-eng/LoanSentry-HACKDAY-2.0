import re
from urllib.parse import urlparse

RULES = [
 {"id":"advance_fee","weight":30,"patterns":[r"\bpay (?:a )?(?:processing|registration|file|approval|insurance) fee\b",r"\badvance (?:fee|payment)\b",r"\bupfront fee\b",r"प्रोसेसिंग फीस",r"पहले फीस",r"अग्रिम शुल्क",r"प्रोसेसिंग फी",r"आधी फी",r"आधी रक्कम"],
  "title":"Advance-fee request","detail":{"English":"The message appears to ask for money before the loan is released. Verify any charge independently.","हिन्दी":"मैसेज में लोन मिलने से पहले पैसे/फीस मांगने का संकेत है। किसी भी शुल्क की स्वतंत्र रूप से जांच करें।","मराठी":"कर्ज मिळण्यापूर्वी पैसे किंवा फी मागितल्याचा संकेत आहे. कोणतेही शुल्क स्वतंत्रपणे तपासा."}},
 {"id":"otp_pin","weight":35,"patterns":[r"\b(?:share|send|tell|provide)\s+(?:your\s+)?(?:otp|one.time.password|pin|upi pin)\b",r"\b(?:otp|upi pin)\s+(?:required|needed|send)\b",r"ओटीपी बताएं",r"ओटीपी भेजें",r"पिन बताएं",r"ओटीपी शेयर",r"ओटीपी सांगा",r"पिन सांगा",r"ओटीपी पाठवा"],
  "title":"OTP/PIN request","detail":{"English":"The text appears to request a secret authentication code or PIN. Never disclose these to a sender.","हिन्दी":"मैसेज OTP या PIN मांगता हुआ दिखता है। इन्हें किसी भी व्यक्ति के साथ साझा न करें।","मराठी":"मेसेज OTP किंवा PIN मागत असल्याचे दिसते. हे कोणालाही सांगू नका."}},
 {"id":"urgency","weight":15,"patterns":[r"\b(?:within|in)\s+\d+\s*(?:minutes?|hours?)\b",r"\bact now\b",r"\blimited time\b",r"\boffer expires\b",r"अभी आवेदन",r"तुरंत करें",r"आज ही",r"जल्दी करें",r"आत्ताच अर्ज",r"लगेच करा",r"आजच"],
  "title":"Urgency or pressure","detail":{"English":"The message uses time pressure. Pause and verify the offer rather than acting immediately.","हिन्दी":"मैसेज तुरंत कार्रवाई का दबाव बनाता है। जल्दबाजी न करें और पहले जांच करें।","मराठी":"मेसेज तातडीने कृती करण्याचा दबाव टाकतो. घाई न करता आधी पडताळणी करा."}},
 {"id":"guaranteed","weight":15,"patterns":[r"\bguaranteed approval\b",r"\bno credit check\b",r"\bloan approved instantly\b",r"\b100% approval\b",r"गारंटीड लोन",r"बिना जांच लोन",r"तुरंत लोन मंजूर",r"हमीचे कर्ज",r"क्रेडिट तपासणी नाही",r"लगेच कर्ज मंजूर"],
  "title":"Unrealistic approval promise","detail":{"English":"The offer promises unusually easy or guaranteed approval. Treat such claims cautiously and verify the lender.","हिन्दी":"मैसेज बहुत आसान या गारंटीड मंजूरी का दावा करता है। ऐसे दावों की जांच करें।","मराठी":"मेसेज सहज किंवा हमखास मंजुरीचे आश्वासन देतो. अशा दाव्यांची पडताळणी करा."}},
 {"id":"personal_data","weight":20,"patterns":[r"\b(?:send|share|upload)\s+(?:your\s+)?(?:aadhaar|pan|bank details|card details)\b",r"\bfull card number\b",r"\bcvv\b",r"आधार भेजें",r"पैन भेजें",r"बैंक विवरण भेजें",r"आधार पाठवा",r"पॅन पाठवा",r"बँक तपशील पाठवा"],
  "title":"Sensitive-data request","detail":{"English":"The message appears to request sensitive identity, banking, or card information. Do not send it through an unverified channel.","हिन्दी":"मैसेज संवेदनशील पहचान या बैंक जानकारी मांगता हुआ दिखता है। असत्यापित माध्यम से न भेजें।","मराठी":"मेसेज संवेदनशील ओळख किंवा बँक माहिती मागत असल्याचे दिसते. अप्रमाणित माध्यमातून पाठवू नका."}}
]

for _rule in RULES:
    _rule["detail"]["Hindi"] = _rule["detail"].get("हिन्दी", _rule["detail"]["English"])
    _rule["detail"]["Marathi"] = _rule["detail"].get("मराठी", _rule["detail"]["English"])

URL_RE = re.compile(r"https?://[^\s<>\]\[()]+|www\.[^\s<>\]\[()]+", re.I)
SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","shorturl.at","rebrand.ly","ow.ly","buff.ly","tiny.cc"}

def _urls(text):
    out=[]
    for raw in URL_RE.findall(text):
        url=raw.rstrip(".,!?;:")
        host=(urlparse(url if "://" in url else "http://"+url).hostname or "").lower()
        flags=[]
        if host in SHORTENERS: flags.append("shortened URL")
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}",host): flags.append("IP-address host")
        if "xn--" in host: flags.append("punycode host")
        parsed=urlparse(url if "://" in url else "http://"+url)
        if "@" in parsed.netloc: flags.append("misleading @ symbol")
        if parsed.username or parsed.password: flags.append("embedded credentials")
        if host.count(".") >= 4: flags.append("complex subdomain")
        out.append((url,flags))
    return out

def analyze_message(message):
    txt=message.lower(); reasons=[]; score=0
    for rule in RULES:
        for pattern in rule["patterns"]:
            match=re.search(pattern,txt,re.I)
            if match:
                reasons.append({"id":rule["id"],"title":rule["title"],"weight":rule["weight"],"match":match.group(0),"detail":rule["detail"]})
                score += rule["weight"]
                break
    found_urls=_urls(message)
    url_details=[{"url":url,"flags":flags} for url,flags in found_urls]
    for url,flags in found_urls:
        if flags:
            reasons.append({"id":"url_pattern","title":"Link pattern needs caution","weight":15,"match":url,"detail":{
             "English":"This URL has a pattern commonly used to obscure the destination. It was not opened.",
             "हिन्दी":"इस URL में गंतव्य छिपाने वाला पैटर्न दिखता है। इसे खोला नहीं गया।",
             "मराठी":"या URL मध्ये गंतव्य लपवणारा नमुना दिसतो. तो उघडलेला नाही.",
             "Hindi":"इस URL में गंतव्य छिपाने वाला पैटर्न दिखता है। इसे खोला नहीं गया।",
             "Marathi":"या URL मध्ये गंतव्य लपवणारा नमुना दिसतो. तो उघडलेला नाही."}})
            score += 15
    score=min(score,100)
    if score>=50:
        label="High number of warning signs"
        summaries=["Several warning signs were found. Do not pay or share information until you independently verify the lender.","कई चेतावनी संकेत मिले हैं। स्वतंत्र रूप से जांच किए बिना पैसे न दें और जानकारी साझा न करें।","अनेक धोक्याचे संकेत आढळले. स्वतंत्र पडताळणी केल्याशिवाय पैसे देऊ नका किंवा माहिती शेअर करू नका."]
    elif score>=25:
        label="Some warning signs found"
        summaries=["Some warning signs were found. Pause and verify the lender through independent, trusted sources.","कुछ चेतावनी संकेत मिले हैं। रुकें और भरोसेमंद स्वतंत्र स्रोतों से जांच करें।","काही धोक्याचे संकेत आढळले. थांबा आणि विश्वासार्ह स्वतंत्र स्रोतांद्वारे पडताळणी करा."]
    else:
        label="Few configured warning signs found"
        summaries=["Few configured warning signs were detected. This does not mean the message or lender is legitimate.","कम चेतावनी संकेत मिले हैं। इसका मतलब यह नहीं कि मैसेज या ऋणदाता असली है।","कमी धोक्याचे संकेत आढळले. याचा अर्थ मेसेज किंवा कर्जदाता खरा आहे असा होत नाही."]
    summary=dict(zip(["English","हिन्दी","मराठी"],summaries))
    summary["Hindi"]=summary["हिन्दी"]; summary["Marathi"]=summary["मराठी"]
    return {"score":score,"label":label,"summary":summary,"reasons":reasons,"urls":[u for u,_ in found_urls],"url_details":url_details}

SAFE_STEPS={
 "English":["Do not share OTPs, UPI PINs, passwords, CVV, or full card details.","Do not pay an advance fee based only on a message or call.","Verify the lender independently through official sources.","Do not click suspicious links; navigate to a verified website yourself.","If you suspect fraud, contact your bank through its official channel promptly."],
 "हिन्दी":["OTP, UPI PIN, पासवर्ड, CVV या पूरे कार्ड विवरण साझा न करें।","केवल मैसेज या कॉल के आधार पर अग्रिम शुल्क न दें।","ऋणदाता की जांच आधिकारिक और स्वतंत्र स्रोतों से करें।","संदिग्ध लिंक न खोलें; सत्यापित वेबसाइट स्वयं टाइप करें।","धोखाधड़ी का संदेह हो तो बैंक के आधिकारिक माध्यम से संपर्क करें।"],
 "मराठी":["OTP, UPI PIN, पासवर्ड, CVV किंवा पूर्ण कार्ड तपशील शेअर करू नका.","फक्त मेसेज किंवा कॉलवर विश्वास ठेवून आगाऊ फी भरू नका.","कर्जदात्याची अधिकृत आणि स्वतंत्र स्रोतांद्वारे पडताळणी करा.","संशयास्पद लिंक उघडू नका; सत्यापित वेबसाइट स्वतः टाइप करा.","फसवणुकीचा संशय असल्यास बँकेशी अधिकृत माध्यमातून संपर्क साधा."]
}
SAFE_STEPS["Hindi"]=SAFE_STEPS["हिन्दी"]; SAFE_STEPS["Marathi"]=SAFE_STEPS["मराठी"]

EXAMPLES={
 "Example A — Advance fee + urgency":"Congratulations! Your instant loan is approved. Pay a processing fee now within 10 minutes to release funds. Apply today: https://bit.ly/demo-loan",
 "Example B — OTP request":"Your loan verification is pending. Send your OTP and UPI PIN to our agent to complete approval.",
 "Example C — Marathi":"तुमचे कर्ज लगेच मंजूर! आधी प्रोसेसिंग फी भरा आणि OTP सांगा.",
 "Example D — No obvious warning phrase":"You may review the personal loan product details and eligibility criteria on our website. Terms and conditions apply."
}

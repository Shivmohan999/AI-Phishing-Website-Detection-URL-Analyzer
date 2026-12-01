
/* =====================================
   PhishGuard AI 1.0
   Smart Voice Assistant
   Hindi + English
===================================== */

const PhishGuardVoice = {

    enabled: true,
    language: "en-IN",

    speak: function (message) {
        if (!this.enabled) return;

        if (!("speechSynthesis" in window)) {
            alert("Your browser does not support voice.");
            return;
        }

        window.speechSynthesis.cancel();

        const speech = new SpeechSynthesisUtterance(message);

        speech.lang = this.language;
        speech.rate = 0.95;
        speech.pitch = 1;
        speech.volume = 1;

        window.speechSynthesis.speak(speech);
    },

    startAnalysis: function () {

        if (this.language === "hi-IN") {
            this.speak(
                "Kripya intezar karein. Main aapke URL ki security jaanch kar raha hoon."
            );
        } else {
            this.speak(
                "Please wait. I am analyzing your URL for potential security threats."
            );
        }
    },

    announceResult: function (result, reasons = []) {

        const isPhishing = String(result)
            .toLowerCase()
            .includes("phishing");

        let message = "";

        if (this.language === "hi-IN") {

            if (isPhishing) {
                message =
                    "Savdhan! Is URL ko phishing ke roop mein classify kiya gaya hai. Apna password ya personal information is website par enter na karein.";
            } else {
                message =
                    "Is URL ko hamare machine learning model ne legitimate classify kiya hai. Phir bhi online savdhani bartein.";
            }

        } else {

            if (isPhishing) {
                message =
                    "Warning! This URL has been classified as phishing. Do not enter your password or personal information.";
            } else {
                message =
                    "This URL has been classified as legitimate by our machine learning model. Always remain cautious online.";
            }
        }

        if (reasons.length > 0) {
            message +=
                this.language === "hi-IN"
                    ? " Jaanch ke karan: "
                    : " Detection reasons: ";

            message += reasons.slice(0, 3).join(", ");
        }

        this.speak(message);
    },

    setLanguage: function (language) {
        this.language = language === "hi" ? "hi-IN" : "en-IN";
    },

    toggle: function () {
        this.enabled = !this.enabled;

        if (!this.enabled) {
            this.stop();
        }

        return this.enabled;
    },

    pause: function () {
        window.speechSynthesis.pause();
    },

    resume: function () {
        window.speechSynthesis.resume();
    },

    stop: function () {
        window.speechSynthesis.cancel();
    }
};

// Make assistant available to HTML pages
window.PhishGuardVoice = PhishGuardVoice;

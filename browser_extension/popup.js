// ATENÇÃO: Substitua a URL abaixo pela URL pública da sua API no Fly.io
const API_URL = "https://ia-contra-fraude.fly.dev/api/v1/analyze";
// Se configurou a variável API_KEY_SECRET no Fly.io, insira a mesma chave abaixo para a extensão conseguir autenticar
const API_KEY = ""; 

document.addEventListener('DOMContentLoaded', async () => {
    const urlDisplay = document.getElementById('current-url');
    const analyzeBtn = document.getElementById('analyze-btn');
    const loadingDiv = document.getElementById('loading');
    const resultDiv = document.getElementById('result');
    const verdictEl = document.getElementById('verdict');
    const analysisTextEl = document.getElementById('analysis-text');
    const voiceToggle = document.getElementById('voice-toggle');

    // Pegar a URL da aba ativa
    let activeUrl = "";
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        if (tabs.length > 0) {
            activeUrl = tabs[0].url;
            // Limitar exibição
            urlDisplay.textContent = activeUrl.length > 60 ? activeUrl.substring(0, 60) + '...' : activeUrl;
        } else {
            urlDisplay.textContent = "Não foi possível obter a URL atual.";
            analyzeBtn.disabled = true;
        }
    });

    analyzeBtn.addEventListener('click', async () => {
        if (!activeUrl) return;

        // Reset state
        analyzeBtn.classList.add('hidden');
        loadingDiv.classList.remove('hidden');
        resultDiv.classList.add('hidden');

        // Stop any ongoing TTS
        if (chrome.tts) {
            chrome.tts.stop();
        }

        try {
            const headers = {
                'Content-Type': 'application/json'
            };
            
            if (API_KEY && API_KEY.trim() !== "") {
                headers['x-api-key'] = API_KEY.trim();
            }

            const response = await fetch(API_URL, {
                method: 'POST',
                headers: headers,
                body: JSON.stringify({ text: activeUrl })
            });

            if (!response.ok) {
                let errorMsg = "Erro na comunicação com o servidor.";
                try {
                    const errData = await response.json();
                    if (errData && errData.detail) {
                        errorMsg = errData.detail;
                    }
                } catch (e) {
                    // Se não for JSON ou não tiver detail, usa o status text da resposta HTTP
                    if (response.statusText) {
                        errorMsg = `Erro ${response.status}: ${response.statusText}`;
                    }
                }
                throw new Error(errorMsg);
            }

            const data = await response.json();

            if (data.status === 'success') {
                formatAndDisplayResult(data.analysis);
            } else {
                throw new Error("Erro na análise interna.");
            }

        } catch (error) {
            verdictEl.textContent = "Erro na Análise";
            verdictEl.className = "verdict-erro";
            analysisTextEl.textContent = "Não foi possível obter a análise da página: " + error.message;
        } finally {
            loadingDiv.classList.add('hidden');
            resultDiv.classList.remove('hidden');
            analyzeBtn.classList.remove('hidden');
            analyzeBtn.textContent = "Re-Analisar";
        }
    });

    function formatAndDisplayResult(markdownText) {
        // Função simples para converter o Markdown do Gemini para algo visível
        // 1. Achar Veredito
        if (markdownText.includes("Veredito: **SEGURO**") || markdownText.includes("Veredito:** :green[**SEGURO**]") || markdownText.includes("SEGURO")) {
            verdictEl.textContent = "✅ SITE SEGURO";
            verdictEl.className = "verdict-seguro";
        } else if (markdownText.includes("GOLPE") || markdownText.includes("PHISHING") || markdownText.includes("MALWARE")) {
            verdictEl.textContent = "🚨 ALERTA DE GOLPE!";
            verdictEl.className = "verdict-golpe";
        } else if (markdownText.includes("ALERTA") || markdownText.includes("SUSPEITO")) {
            verdictEl.textContent = "⚠️ ATENÇÃO: SITE SUSPEITO";
            verdictEl.className = "verdict-alerta";
        } else {
            verdictEl.textContent = "ℹ️ ANÁLISE CONCLUÍDA";
            verdictEl.className = "verdict-erro";
        }

        // Limpar formatações de markdown básicas (*) do texto principal
        let textClean = markdownText.replace(/\*\*/g, ''); // Tira negrito
        textClean = textClean.replace(/#/g, ''); // Tira headers
        textClean = textClean.replace(/:green\[(.*?)\]/g, '$1'); // Limpeza customizada Streamlit
        textClean = textClean.replace(/:red\[(.*?)\]/g, '$1');

        // O texto extraído já removeu as tags e negritos, fica bem melhor para a leitura de TTS.
        let plainTextSpeech = textClean.replace(/#/g, '');

        // Renderiza a resposta externa como texto, nunca como HTML.
        analysisTextEl.textContent = textClean;
        analysisTextEl.style.whiteSpace = 'pre-wrap';

        // Narrar Resultado se o toggle estiver ativo
        if (voiceToggle.checked && chrome.tts) {
            let spokenVerdict = verdictEl.textContent.replace(/✅|🚨|⚠️|ℹ️/g, "").trim();
            let msgToSpeak = spokenVerdict + ". " + plainTextSpeech;
            chrome.tts.speak(msgToSpeak, { 'lang': 'pt-BR', 'rate': 1.1 });
        }
    }
});

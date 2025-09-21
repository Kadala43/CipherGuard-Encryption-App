document.addEventListener('DOMContentLoaded', () => {
    // --- DOM Element References ---
    const tabBtns = document.querySelectorAll('.tab-btn');
    const passwordInput = document.getElementById('password');
    const viewPasswordInput = document.getElementById('view-password');
    const statusMessage = document.getElementById('status-message');
    
    // File Encrypt Tab
    const dropZoneEncrypt = document.getElementById('drop-zone-encrypt');
    const filePathEncrypt = document.getElementById('file-path-encrypt');
    const encryptFileBtn = document.getElementById('encrypt-file-btn');
    
    // File Decrypt Tab
    const dropZoneDecrypt = document.getElementById('drop-zone-decrypt');
    const filePathDecrypt = document.getElementById('file-path-decrypt');
    const decryptFileBtn = document.getElementById('decrypt-file-btn');
    const viewBtn = document.getElementById('view-btn');
    const secureViewInfo = document.getElementById('secure-view-info');

    // Text Tab
    const textInput = document.getElementById('text-input');
    const textOutput = document.getElementById('text-output');
    const encryptTextBtn = document.getElementById('encrypt-text-btn');
    const decryptTextBtn = document.getElementById('decrypt-text-btn');
    const copyTextBtn = document.getElementById('copy-text-btn'); // <-- Moved from bottom
    const clearTextBtn = document.getElementById('clear-text-btn'); // <-- Moved from bottom

    const actionContainers = document.querySelectorAll('.action-buttons');

    // --- State Management ---
    let currentTab = 'file-encrypt';
    let encryptFilePath = '';
    let decryptFilePath = '';

    // --- Event Listeners ---
    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            currentTab = btn.dataset.tab;
            updateActiveTab();
            updateButtonStates();
        });
    });

    const handleFileBrowse = async (isEncrypt) => {
        const path = await eel.select_file()();
        if (path) {
            if (isEncrypt) {
                encryptFilePath = path;
                filePathEncrypt.textContent = path.split(/[\\/]/).pop();
            } else {
                decryptFilePath = path;
                filePathDecrypt.textContent = path.split(/[\\/]/).pop();
            }
            updateButtonStates();
        }
    };
    
    dropZoneEncrypt.addEventListener('click', () => handleFileBrowse(true));
    dropZoneDecrypt.addEventListener('click', () => handleFileBrowse(false));

    passwordInput.addEventListener('input', updateButtonStates);
    viewPasswordInput.addEventListener('input', updateButtonStates);
    textInput.addEventListener('input', updateButtonStates);
    textOutput.addEventListener('input', updateButtonStates);

    encryptFileBtn.addEventListener('click', () => handleFileProcessing('encrypt'));
    decryptFileBtn.addEventListener('click', () => handleFileProcessing('decrypt'));
    viewBtn.addEventListener('click', handleSecureView);
    encryptTextBtn.addEventListener('click', () => handleTextProcessing('encrypt'));
    decryptTextBtn.addEventListener('click', () => handleTextProcessing('decrypt'));
    
    // Event listeners for new button locations
    copyTextBtn.addEventListener('click', () => {
        if (textOutput.value) {
            navigator.clipboard.writeText(textOutput.value)
                .then(() => displayStatus('success', 'Result copied to clipboard!'))
                .catch(() => displayStatus('error', 'Failed to copy text.'));
        }
    });

    clearTextBtn.addEventListener('click', () => {
        textOutput.value = '';
        clearStatus();
        updateButtonStates();
    });

    // --- Core Functions ---
    function updateActiveTab() {
        tabBtns.forEach(btn => btn.classList.toggle('active', btn.dataset.tab === currentTab));
        document.querySelectorAll('.tab-content').forEach(content => content.classList.toggle('active', content.id === `${currentTab}-tab`));
        actionContainers.forEach(container => container.classList.toggle('active', container.id === `actions-${currentTab}`));
        clearStatus();
    }

    function updateButtonStates() {
        const hasPassword = passwordInput.value.length > 0;
        
        encryptFileBtn.disabled = !(encryptFilePath && hasPassword);
        decryptFileBtn.disabled = !(decryptFilePath && hasPassword);
        viewBtn.disabled = !(decryptFilePath && hasPassword);
        encryptTextBtn.disabled = !(textInput.value && hasPassword);
        decryptTextBtn.disabled = !(textInput.value && hasPassword);
        
        // Logic for new buttons
        copyTextBtn.disabled = !textOutput.value;
        clearTextBtn.disabled = !textOutput.value;
    }

    async function handleFileProcessing(mode) {
        const isEncrypting = mode === 'encrypt';
        const inputPath = isEncrypting ? encryptFilePath : decryptFilePath;
        const mainPassword = passwordInput.value;
        const viewPassword = viewPasswordInput.value;
        const outputPath = await eel.select_save_location(inputPath, isEncrypting)();
        if (!outputPath) return;
        const result = await eel.process_file(mode, inputPath, outputPath, mainPassword, viewPassword)();
        let message = result.message;
        if (result.status === 'success' && result.duration) {
            message += ` (Completed in ${result.duration} seconds)`;
        }
        displayStatus(result.status, message);
    }

    async function handleSecureView() {
        const result = await eel.secure_view_file(decryptFilePath, passwordInput.value)();
        let message = result.message;
        if (result.status === 'success' && result.duration) {
            message += ` (Completed in ${result.duration} seconds)`;
        }
        if (result.status === 'success') {
            displayStatus(result.status, message);
            secureViewInfo.textContent = "IMPORTANT: Close this CipherGuard window when you are done to securely delete the temporary file.";
            secureViewInfo.className = 'status-message status-info';
            secureViewInfo.style.display = 'block';
        } else {
            displayStatus(result.status, message);
        }
    }

    async function handleTextProcessing(mode) {
        const result = await eel.process_text(mode, textInput.value, passwordInput.value)();
        if (result.status === 'success') {
            textOutput.value = result.text;
            displayStatus('success', `Text successfully ${mode}ed.`);
        } else {
            displayStatus('error', result.message);
        }
        updateButtonStates();
    }

    function displayStatus(status, message) {
        secureViewInfo.style.display = 'none';
        statusMessage.textContent = message;
        statusMessage.className = `status-message status-${status}`;
        statusMessage.style.display = 'block';
    }

    function clearStatus() {
        statusMessage.style.display = 'none';
        secureViewInfo.style.display = 'none';
    }

    // Initial setup
    updateActiveTab();
    updateButtonStates();
});
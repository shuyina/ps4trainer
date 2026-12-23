function setLayout(theme) {
    var styleSheet = document.getElementById('main-stylesheet');
    var safeTheme = (typeof theme === 'string' && theme.trim()) ? theme.trim() : 'index';

    if (styleSheet) {
        if (window.DISABLE_EXTERNAL_CSS) {
            styleSheet.removeAttribute('href');
        } else {
            var fileName = (safeTheme.slice(-4) === '.css') ? safeTheme : safeTheme + '.css';
            styleSheet.setAttribute('href', './include/css/layouts/' + fileName);
        }
    }

    if (typeof storage !== 'undefined' && storage && typeof storage.set === 'function') {
        storage.set('theme', safeTheme);
    }

    var initialScreen = (typeof ui !== 'undefined' && ui && ui.initialScreen)
        ? ui.initialScreen
        : document.getElementById('initial-screen');
    var clickText = (typeof ui !== 'undefined' && ui && ui.clickToStartText)
        ? ui.clickToStartText
        : document.getElementById('click-to-start-text');

    if (initialScreen) {
        initialScreen.classList.toggle('compact', safeTheme === 'compact');
    }

    if (clickText) {
        var chain = (typeof user !== 'undefined' && user) ? user.exploitChain : undefined;
        var label = (safeTheme === 'compact' && typeof getChainLabel === 'function')
            ? getChainLabel(chain)
            : ((window.lang && window.lang.clickToStart) || 'Click to Start');
        clickText.textContent = label;
    }
}

function setTheme(color) {
    var styleSheet = document.getElementById('color-stylesheet');
    var safeColor = (typeof color === 'string' && color.trim()) ? color.trim() : 'default';

    if (styleSheet) {
        if (window.DISABLE_EXTERNAL_CSS) {
            styleSheet.removeAttribute('href');
        } else {
            var fileName = (safeColor.slice(-4) === '.css') ? safeColor : safeColor + '.css';
            styleSheet.setAttribute('href', './include/css/colors/' + fileName);
        }
    }

    if (typeof storage !== 'undefined' && storage && typeof storage.set === 'function') {
        storage.set('color', safeColor);
    }
}

function loadLayout() {
    var savedTheme = (typeof storage !== 'undefined' && storage && typeof storage.getString === 'function')
        ? storage.getString('theme', 'index')
        : 'index';

    var radioElement = document.querySelector('input[name="theme"][value="' + CSS.escape(savedTheme) + '"]');

    if (!radioElement) {
        savedTheme = 'index';
        radioElement = document.querySelector('input[name="theme"][value="index"]');
        if (typeof storage !== 'undefined' && storage && typeof storage.set === 'function') {
            storage.set('theme', 'index');
        }
    }

    setLayout(savedTheme);

    if (radioElement) {
        radioElement.checked = true;
    }
}

function loadTheme() {
    var savedColor = (typeof storage !== 'undefined' && storage && typeof storage.getString === 'function')
        ? storage.getString('color', 'default')
        : 'default';

    var radioElement = document.querySelector('input[name="colorTheme"][value="' + CSS.escape(savedColor) + '"]');

    if (!radioElement) {
        savedColor = 'default';
        radioElement = document.querySelector('input[name="colorTheme"][value="default"]');
        if (typeof storage !== 'undefined' && storage && typeof storage.set === 'function') {
            storage.set('color', 'default');
        }
    }

    setTheme(savedColor);

    if (radioElement) {
        radioElement.checked = true;
    }
}
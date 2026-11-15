const stepCredentials = document.getElementById('step-credentials')
const stepEnroll = document.getElementById('step-enroll')
const stepTotp = document.getElementById('step-totp')
const messageBox = document.getElementById('message')

// Gardés en mémoire seulement (jamais dans localStorage ni dans un cookie)
let currentUsername = ''
let currentPassword = ''

const showStep = (step) => {
  for (const s of [stepCredentials, stepEnroll, stepTotp]) {
    s.hidden = s !== step
  }
  messageBox.textContent = ''
  step.querySelector('input')?.focus()
}

// textContent : le texte est affiché tel quel, jamais interprété comme du HTML (parade XSS)
const showMessage = (text) => {
  messageBox.textContent = text
}

// Envoie du JSON et renvoie { status, data }, que la réponse du serveur soit du JSON ou du texte
const postJson = async (url, body) => {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
    const raw = await res.text()
    let data
    try {
      data = JSON.parse(raw)
    } catch {
      data = { message: raw }
    }
    return { status: res.status, data }
  } catch {
    return { status: 0, data: { message: 'Serveur injoignable.' } }
  }
}

// Étape 1 : identifiant + mot de passe
document.getElementById('login-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  currentUsername = document.getElementById('username').value.trim()
  currentPassword = document.getElementById('password').value

  const { status, data } = await postJson('/auth/login', {
    username: currentUsername,
    password: currentPassword
  })

  if (status === 401) {
    return showMessage("Nom d'utilisateur ou mot de passe incorrect.")
  }

  // 403 : la 2FA n'est pas encore activée, on lance l'enrôlement
  if (status === 403) {
    return startEnrollment()
  }

  // 200 + requires2FA : mot de passe validé, on attend le code TOTP
  if (status === 200 && data.requires2FA) {
    currentPassword = ''
    return showStep(stepTotp)
  }

  showMessage(data.message || 'Erreur inattendue. Réessayez.')
})

// Enrôlement : demande le secret et le QR code au serveur
const startEnrollment = async () => {
  const { status, data } = await postJson('/auth/2fa/setup', {
    username: currentUsername,
    password: currentPassword
  })

  if (status !== 200) {
    return showMessage(data.message || "Impossible d'initialiser la 2FA.")
  }

  document.getElementById('qr').src = data.qrCode
  document.getElementById('secret').textContent = data.secret
  showStep(stepEnroll)
  showMessage('La 2FA est obligatoire : scannez le QR code, puis saisissez le premier code.')
}

// Confirmation : le premier code prouve que le téléphone est synchronisé
document.getElementById('confirm-form').addEventListener('submit', async (event) => {
  event.preventDefault()

  const { status } = await postJson('/auth/2fa/confirm', {
    username: currentUsername,
    token: document.getElementById('confirm-code').value.trim()
  })

  if (status !== 200) {
    return showMessage('Code invalide ou expiré.')
  }

  currentPassword = ''
  showStep(stepTotp)
  showMessage('2FA activée. Saisissez le code actuel pour terminer la connexion.')
})

// Étape 2 : code TOTP, le serveur distribue alors les cookies
document.getElementById('totp-form').addEventListener('submit', async (event) => {
  event.preventDefault()

  const { status } = await postJson('/api/auth/verify-2fa', {
    username: currentUsername,
    token: document.getElementById('totp-code').value.trim()
  })

  if (status === 200) {
    window.location.href = '/bat-computer'
    return
  }

  showMessage('Code invalide ou expiré.')
})
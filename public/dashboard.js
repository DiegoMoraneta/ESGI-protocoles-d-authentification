async function fetchWithRetry(url, options = {}) {
  let response = await fetch(url, options)

  if (response.status === 401) {
    console.warn('JWT expiré. Tentative de rafraîchissement automatique...')

    const refreshResponse = await fetch('/api/auth/refresh', { method: 'POST' })

    if (refreshResponse.ok) {
      console.log('Nouveau JWT obtenu ! Rejeu de la requête initiale :', url)
      response = await fetch(url, options)
    } else {
      console.error('Le refreshToken est invalide, expiré ou révoqué. Retour au login.')
      window.location.href = '/auth/login'
      return null
    }
  }

  return response
}

async function loadBatComputer() {
  const meResponse = await fetchWithRetry('/api/me')
  if (!meResponse) return
  const user = await meResponse.json()

  document.getElementById('welcome-message').textContent =
    `Bienvenue, Justicier ${user.username}`

  const secretsResponse = await fetchWithRetry('/api/secrets')
  if (!secretsResponse) return
  const gadgets = await secretsResponse.json()

  const arsenal = document.getElementById('arsenal')
  arsenal.innerHTML = ''

  gadgets.forEach(gadget => {
    const card = document.createElement('article')
    card.className = 'gadget'

    const image = document.createElement('img')
    image.src = gadget.image
    image.alt = gadget.name
    image.className = 'gadget-image'

    const name = document.createElement('h3')
    name.textContent = gadget.name

    const description = document.createElement('p')
    description.textContent = gadget.desc

    card.append(image, name, description)
    arsenal.appendChild(card)
  })
}

// Bouton d'action : permet de tester le rejeu sans recharger la page
document.getElementById('refresh-btn').addEventListener('click', loadBatComputer)

loadBatComputer()
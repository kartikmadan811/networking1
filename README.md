# Sealed: zero-knowledge secure messenger (PBL project)

Real-time messenger where each message is encrypted in the sender's browser (PBKDF2 -> AES-256-GCM).
The receiver sees only a sealed envelope until they enter the correct passcode. The server relays ciphertext only.

## Run locally
    npm install
    npm start        # http://localhost:3000  (open in two browser windows)

## Deploy (GitHub + Render, free)
GitHub Pages hosts static files only, so it cannot run the Node/Socket.IO backend. Use GitHub for the code and Render for hosting.

1. Create an empty repo on github.com, then in this folder:
       git init && git add . && git commit -m "Sealed messenger"
       git branch -M main
       git remote add origin https://github.com/<you>/sealed.git
       git push -u origin main
2. On render.com: New + -> Web Service -> connect the repo.
3. Runtime Node, Build command `npm install`, Start command `npm start`, Free plan -> Deploy.
4. Open the https URL Render gives you. Share it with a friend, join the same channel, agree the passcode offline.

Free Render services sleep after inactivity (first load takes ~30s) and messages are held in memory, so they reset on restart.

## Security notes / limits
- The passcode is never sent anywhere. Share it through a different channel than the app.
- Strength depends on passcode strength; use long random passphrases.
- Anyone who knows the channel name can see ciphertext; no accounts or authentication in this version.

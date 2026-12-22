# Pandi para iPhone (app nativa)

Proyecto Capacitor + Xcode. Para compilarlo hace falta un Mac con Xcode (o un Mac en la nube) y una cuenta de Apple Developer.

1. La web ya compilada está en la raíz de este repositorio; el script la usa sola.
2. `npm install`, después `node build-www.js` y `npx cap sync ios`.
3. Abre `ios/App/App.xcodeproj` en Xcode, elige tu equipo en *Signing & Capabilities* y usa *Product → Archive* para subirla a App Store Connect.

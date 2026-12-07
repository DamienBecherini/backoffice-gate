# Accès au back-office : créer votre clé d'accès

*Modèle à envoyer avec le lien d'inscription. Remplacez les passages entre crochets.*

Pour entrer dans le back-office de [nom du site], vous n'aurez plus de mot de passe à retenir : vous utiliserez une
**clé d'accès** (passkey), déverrouillée par l'empreinte, le visage ou le code de votre téléphone ou de votre
ordinateur.

## Votre lien

Vous recevez un lien personnel, séparément de ce message. Il ne sert qu'une fois et reste valable 72 heures. Ne le
transférez à personne : la première personne qui l'ouvre crée la clé.

## Avant de commencer

- **Ouvrez le lien sur l'appareil et dans le navigateur que vous utiliserez ensuite.** La clé reste là où elle est
  créée : une clé créée dans Chrome est gardée par Google et peut ne pas être proposée dans Firefox, une clé créée
  sur un iPhone est gardée par le trousseau iCloud. Pour un autre appareil, demandez un nouveau lien.
- Prévoyez une dizaine de minutes, et une application d'authentification si vous voulez la méthode de secours
  (Google Authenticator, Microsoft Authenticator, 2FAS, Aegis…).

## Les étapes

1. Ouvrez le lien, donnez un nom à cet appareil si vous le souhaitez, puis touchez « Créer ma clé d'accès ».
2. Votre appareil affiche ses propres écrans : confirmez avec votre empreinte, votre visage ou votre code.
   - Sur un ordinateur avec Chrome, le **Gestionnaire de mots de passe de Google** peut demander le code de
     verrouillage de votre téléphone, la première fois. C'est normal : ce code reste chez Google et sur votre
     appareil, nous ne le voyons jamais.
   - Sous Windows, la fenêtre de **Windows Hello** peut proposer « cet appareil » ou « un téléphone » : choisissez
     l'appareil sur lequel vous voulez garder la clé.
   - Si la page indique que cet appareil a déjà une clé pour ce compte, confirmez avec elle : la suite est la même.
3. **Méthode de secours (recommandée)**, au cas où vous perdriez cet appareil : scannez le QR code avec votre
   application d'authentification, choisissez un mot de passe d'au moins 12 caractères, puis saisissez le code à six
   chiffres affiché par l'application. Vous avez 30 minutes, et une faute de frappe se corrige sans tout recommencer.
   Vous pouvez aussi passer cette étape et la faire plus tard : tant que vous n'en avez pas, la page de connexion
   propose « Ajouter une méthode de secours » après chaque connexion, et vous demande encore une fois votre clé
   d'accès.
   - Si votre navigateur propose d'enregistrer ce mot de passe, il le range sous « [identifiant] (barrière) ». S'il
     propose à la place de mettre à jour le mot de passe du back-office lui-même (WordPress, par exemple), refusez :
     ce sont deux mots de passe différents.
4. « C'est prêt. » : c'est terminé.

## Ensuite

- Pour entrer : [adresse du back-office], puis « Se connecter avec une clé d'accès ».
- Si votre appareil répond qu'aucune clé d'accès n'est disponible (cela arrive avec Firefox sur Android) : ouvrez
  « Ma clé d'accès n'est pas proposée », saisissez votre identifiant ([identifiant]) et validez. Ce navigateur s'en
  souvient pour les fois suivantes.
- Sans votre appareil : « Autre méthode : mot de passe et code », avec votre identifiant ([identifiant]), votre mot
  de passe et le code du moment. Le champ affiche ensuite « [identifiant] (barrière) » : c'est normal, c'est le nom
  sous lequel votre navigateur range ce mot de passe.
- La connexion dure 12 heures au plus ; « Se déconnecter » la termine.

## À savoir

- Nous ne vous demanderons jamais votre code, votre mot de passe ni un code de l'application, ni par e-mail ni par
  téléphone.
- Appareil perdu, changé, ou une question : [contact]. Nous retirons la clé de cet appareil et, si besoin, vous envoyons un nouveau lien.

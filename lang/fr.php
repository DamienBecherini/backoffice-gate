<?php

// French. Key: the English text in the code; value: its translation. A missing entry shows the English text.
return [
    // Sign-in page
    'Sign in' => 'Connexion',
    'You are signed in as :user.' => 'Vous êtes connecté en tant que :user.',
    'Continue' => 'Continuer',
    'Sign out' => 'Se déconnecter',
    'Sign in with a passkey' => 'Se connecter avec une clé d’accès',
    'Other method: password and code' => 'Autre méthode : mot de passe et code',
    'My passkey is not offered' => 'Ma clé d’accès n’est pas proposée',
    'Some browsers (Firefox on Android, for one) keep a passkey that the device finds only when the site names you.'
        => 'Certains navigateurs (Firefox sur Android, par exemple) gardent une clé d’accès que l’appareil ne retrouve que si le site vous nomme.',
    'Sign in with my passkey' => 'Se connecter avec ma clé d’accès',
    'User name' => 'Identifiant',
    ':name (gate)' => ':name (barrière)',
    'Password' => 'Mot de passe',
    'Code from the authenticator app' => 'Code de l’application d’authentification',

    // Enrollment page
    'Create your passkey' => 'Créer votre clé d’accès',
    'A passkey replaces passwords: your phone or computer unlocks it with your fingerprint, your face or its PIN.'
        => 'Une clé d’accès remplace les mots de passe : votre téléphone ou votre ordinateur la déverrouille avec votre empreinte, votre visage ou son code PIN.',
    'Your browser may show its own screens, for example Google Password Manager asking for your phone\'s screen lock the first time on a computer: that is expected, the code stays with Google and your device.'
        => 'Votre navigateur peut afficher ses propres écrans, par exemple le Gestionnaire de mots de passe de Google qui demande le code de verrouillage de votre téléphone la première fois sur un ordinateur : c’est normal, ce code reste chez Google et sur votre appareil.',
    'Name of this device (optional)' => 'Nom de cet appareil (facultatif)',
    'e.g. work laptop' => 'ex. : ordinateur du bureau',
    'Create my passkey' => 'Créer ma clé d’accès',
    'Passkey created, you are signed in.' => 'Clé d’accès créée, vous êtes connecté.',
    'Recommended: a backup method, if you ever lose this device. Scan this code with an authenticator app, then choose a password.'
        => 'Recommandé : une méthode de secours, si vous perdez un jour cet appareil. Scannez ce code avec une application d’authentification, puis choisissez un mot de passe.',
    'QR code for the authenticator app' => 'QR code pour l’application d’authentification',
    'Or type this key in the app:' => 'Ou saisissez cette clé dans l’application :',
    'Password (:n characters at least)' => 'Mot de passe (:n caractères au moins)',
    'Code shown by the app' => 'Code affiché par l’application',
    'Save the backup method' => 'Enregistrer la méthode de secours',
    'Skip and continue' => 'Passer et continuer',
    'All set.' => 'C’est prêt.',
    'To add a backup method, confirm with your passkey first.' => 'Pour ajouter une méthode de secours, confirmez d’abord avec votre clé d’accès.',
    'Confirm with my passkey' => 'Confirmer avec ma clé d’accès',
    'You can set it up later: the sign-in page offers it after each sign-in.' => 'Vous pourrez la configurer plus tard : la page de connexion la propose après chaque connexion.',
    'You have no backup method: if you lose this device, you will need a new link.' => 'Vous n’avez pas de méthode de secours : si vous perdez cet appareil, il vous faudra un nouveau lien.',
    'Set up a backup method (password and code)' => 'Ajouter une méthode de secours (mot de passe et code)',

    // gate.js
    'Unexpected answer from the server.' => 'Réponse inattendue du serveur.',
    'Error :n' => 'Erreur :n',
    'Cancelled, or no passkey for this site on this device.' => 'Annulé, ou pas de clé d’accès pour ce site sur cet appareil.',
    'Waiting for your passkey…' => 'En attente de votre clé d’accès…',
    'This link is incomplete. Open the full link you received.' => 'Ce lien est incomplet. Ouvrez le lien complet que vous avez reçu.',
    'Follow the instructions of your device…' => 'Suivez les instructions de votre appareil…',
    'This device already has a passkey for this account: confirm with it to continue.'
        => 'Cet appareil a déjà une clé d’accès pour ce compte : confirmez avec elle pour continuer.',

    // API
    'Bad request.' => 'Requête incorrecte.',
    'Unknown action.' => 'Action inconnue.',
    'This link has been used or has expired. Ask for a new one.' => 'Ce lien a déjà servi ou a expiré. Demandez-en un nouveau.',
    'This step has expired. Reload the page.' => 'Cette étape a expiré. Rechargez la page.',
    'The passkey was not accepted.' => 'La clé d’accès n’a pas été acceptée.',
    'This passkey is not registered here.' => 'Cette clé d’accès n’est pas enregistrée ici.',
    'Too many attempts. Try again later.' => 'Trop de tentatives. Réessayez plus tard.',
    'Sign-in failed.' => 'La connexion a échoué.',
    'The password needs at least :n characters.' => 'Le mot de passe doit contenir au moins :n caractères.',
    'This step has expired. Delete the entry added to your authenticator app, then start again from the sign-in page.'
        => 'Cette étape a expiré. Supprimez l’entrée ajoutée dans votre application d’authentification, puis recommencez depuis la page de connexion.',
    'Wrong code. Check the time of your phone.' => 'Code incorrect. Vérifiez l’heure de votre téléphone.',
    'Sign in first.' => 'Connectez-vous d’abord.',

    // WordPress must-use plugin
    '.htaccess block first (lock 1)' => 'Bloc .htaccess en tête (verrou 1)',
    'wp-config.php loads the gate first (lock 2)' => 'wp-config.php charge la barrière en premier (verrou 2)',
    'wp-config.php not found' => 'wp-config.php introuvable',
    'must-use plugin (lock 3)' => 'Extension indispensable (verrou 3)',
    'no page cache: WP_CACHE false' => 'Pas de cache de pages : WP_CACHE à false',
    'no page cache: no advanced-cache.php' => 'Pas de cache de pages : pas de advanced-cache.php',
    'WordPress cron run by the host (DISABLE_WP_CRON)' => 'Tâches planifiées lancées par l’hébergeur (DISABLE_WP_CRON)',
    'wp-cron.php called over HTTP is refused by the gate' => 'wp-cron.php appelé par HTTP est refusé par la barrière',
    'The back office is behind backoffice-gate' => 'Le back-office est protégé par backoffice-gate',
    'backoffice-gate: some protections are missing' => 'backoffice-gate : des protections manquent',
    'Security' => 'Sécurité',
    'WordPress may report that no page cache is detected: that is on purpose. On a back office, a page cache would run before the gate\'s protection inside WordPress and could serve stale pages to the static export. Do not install a page cache plugin; an object cache (Redis) is fine.'
        => 'WordPress peut signaler qu’aucun cache de pages n’est détecté : c’est voulu. Sur un back-office, un cache de pages s’exécuterait avant la protection de la barrière dans WordPress et pourrait servir des pages périmées à l’export statique. N’installez pas d’extension de cache de pages ; un cache d’objets (Redis) ne pose pas de problème.',
    'Run :command again on the server.' => 'Relancez :command sur le serveur.',

    // Pass for a service that posts back from another site (admin bar of WordPress)
    'Connect a service' => 'Connecter un service',
    'Service connection open: :n min' => 'Connexion de service ouverte : :n min',
    'Close now' => 'Fermer maintenant',
    'For a plugin that connects to an outside service (Google Drive, Dropbox, a Google mail account…): the service sends its authorization back from its own site, which the gate refuses. Opens the gate to that for :n minutes, for you only.'
        => 'Pour une extension qui se connecte à un service extérieur (Google Drive, Dropbox, un compte Google d’envoi d’e-mails…) : le service renvoie son autorisation depuis son propre site, ce que la barrière refuse. Ouvre la barrière à ce retour pendant :n minutes, pour vous uniquement.',
    'Service connection open until :time: start the connection from the plugin now (« Authenticate », « Connect »…). It closes by itself.'
        => 'Connexion de service ouverte jusqu’à :time : lancez maintenant la connexion depuis l’extension (« Authenticate », « Connecter »…). Elle se ferme toute seule.',
    'Service connection closed.' => 'Connexion de service fermée.',
    'Only an administrator can connect a service.' => 'Seul un administrateur peut connecter un service.',
    'Sign in through the gate first (a token cannot open a pass).' => 'Connectez-vous d’abord par la barrière (un jeton ne peut pas ouvrir de passage).',
];

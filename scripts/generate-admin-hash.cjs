const crypto = require("crypto");
const readline = require("readline");

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
rl.question("Mot de passe administrateur (12 caractères minimum) : ", password => {
  rl.close();
  if (password.length < 12) {
    console.error("Mot de passe trop court.");
    process.exitCode = 1;
    return;
  }
  const iterations = 310000;
  const salt = crypto.randomBytes(16);
  crypto.pbkdf2(password, salt, iterations, 32, "sha256", (error, key) => {
    if (error) {
      console.error("Impossible de générer le hash.");
      process.exitCode = 1;
      return;
    }
    console.log("\nADMIN_PASSWORD_HASH=");
    console.log("pbkdf2$" + iterations + "$" + salt.toString("base64url") + "$" + key.toString("base64url"));
  });
});

require('dotenv').config();
const bcrypt = require('bcryptjs');
const readline = require('readline');

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout
});

rl.question('Enter your new admin password: ', (password) => {
  if (
    password.length < 12 ||
    !/[a-z]/.test(password) ||
    !/[A-Z]/.test(password) ||
    !/[0-9]/.test(password) ||
    !/[^A-Za-z0-9]/.test(password)
  ) {
    console.log('Password does not meet the security requirements.');
    rl.close();
    return;
  }

  const hash = bcrypt.hashSync(password, 12);

  console.log('\nYour new password hash:\n');
  console.log(hash);

  rl.close();
});
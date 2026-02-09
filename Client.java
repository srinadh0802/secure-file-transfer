
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

public class Client {

    public static void main(String[] args) throws Exception {

        String host = args[0];
        int port = Integer.parseInt(args[1]);
        String userid = args[2];

        Socket socket = new Socket(host, port);

        DataOutputStream out = new DataOutputStream(socket.getOutputStream());


        /* ===================== RSA STEP START ===================== */

 /*
 STEP 1: Load keys
 - Client private key: userid + ".prv"
 - Server public key:  "server.pub"
 (Same logic as Lab 3)
         */
// Load client private key
        byte[] clientPrivateKeyBytes
                = Files.readAllBytes(Paths.get(userid + ".prv"));
        PKCS8EncodedKeySpec clientKeySpec
                = new PKCS8EncodedKeySpec(clientPrivateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        PrivateKey clientPrivateKey
                = keyFactory.generatePrivate(clientKeySpec);

// Load server public key
        byte[] serverPublicKeyBytes
                = Files.readAllBytes(Paths.get("server.pub"));
        X509EncodedKeySpec serverKeySpec
                = new X509EncodedKeySpec(serverPublicKeyBytes);
        PublicKey serverPublicKey
                = keyFactory.generatePublic(serverKeySpec);


        /*
 STEP 2: Generate 16 random bytes
         */
        SecureRandom secureRandom = new SecureRandom();
        byte[] clientRandomBytes = new byte[16];
        secureRandom.nextBytes(clientRandomBytes);

        /*
 STEP 3: Build payload
 payload = userid (bytes) + randomBytes
         */
        byte[] useridBytes = userid.getBytes("UTF-8");

        byte[] payload = new byte[useridBytes.length + clientRandomBytes.length];

        System.arraycopy(useridBytes, 0, payload, 0, useridBytes.length);
        System.arraycopy(clientRandomBytes, 0, payload, useridBytes.length, clientRandomBytes.length);


        /*
 STEP 4: Encrypt payload with RSA
 Algorithm: RSA/ECB/PKCS1Padding
 Key: server PUBLIC key
         */
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, serverPublicKey);

        byte[] encryptedPayload = rsaCipher.doFinal(payload);

        /*
 STEP 5: Sign encrypted payload
 Algorithm: SHA1withRSA
 Key: client PRIVATE key
         */
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(clientPrivateKey);
        signature.update(encryptedPayload);

        byte[] signatureBytes = signature.sign();

        /*
 STEP 6: Send to server (order matters)
         */
        out.writeInt(encryptedPayload.length);
        out.write(encryptedPayload);

        out.writeInt(signatureBytes.length);
        out.write(signatureBytes);

        out.flush();

// Create input stream to receive server response
        DataInputStream in = new DataInputStream(socket.getInputStream());

// Read encrypted combined secret from server
        int encryptedSecretLength = in.readInt();
        byte[] encryptedCombinedSecret = new byte[encryptedSecretLength];
        in.readFully(encryptedCombinedSecret);

// Read server signature
        int serverSignatureLength = in.readInt();
        byte[] serverSignatureBytes = new byte[serverSignatureLength];
        in.readFully(serverSignatureBytes);

// Verify server signature
        Signature serverSig = Signature.getInstance("SHA1withRSA");
        serverSig.initVerify(serverPublicKey);
        serverSig.update(encryptedCombinedSecret);

        boolean serverVerified = serverSig.verify(serverSignatureBytes);

        if (!serverVerified) {
            System.out.println("Server signature verification failed");
            socket.close();
            return;
        }

// Decrypt combined secret using client private key
        Cipher rsaCipher2 = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher2.init(Cipher.DECRYPT_MODE, clientPrivateKey);

        byte[] combinedSecret = rsaCipher2.doFinal(encryptedCombinedSecret);

// Extract client random bytes (first 16 bytes)
        byte[] receivedClientRandom = new byte[16];
        System.arraycopy(combinedSecret, 0, receivedClientRandom, 0, 16);

// Extract server random bytes (last 16 bytes)
        byte[] serverRandomBytes = new byte[16];
        System.arraycopy(combinedSecret, 16, serverRandomBytes, 0, 16);

// Verify freshness: client random must match
        if (!java.util.Arrays.equals(clientRandomBytes, receivedClientRandom)) {
            System.out.println("Client random mismatch — possible attack");
            socket.close();
            return;
        }

// Derive AES key
        SecretKey aesKey = new javax.crypto.spec.SecretKeySpec(
                combinedSecret,
                "AES"
        );

// STEP 6.2 — Generate initial IV using MD5
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] iv = md5.digest(combinedSecret);

// ===== CLIENT COMMAND LOOP =====
java.util.Scanner scanner = new java.util.Scanner(System.in);

while (true) {

    System.out.print("Enter command (ls / get <file> / bye): ");
    String command = scanner.nextLine();

    // Encrypt command
    byte[] encCmd = encryptAES(command.getBytes("UTF-8"), aesKey, iv);

    // Send encrypted command
    out.writeInt(encCmd.length);
    out.write(encCmd);
    out.flush();

    // Update IV after sending
    iv = nextIV(iv);

    // If bye, stop immediately
    if (command.equals("bye")) {
        System.out.println("Disconnected from server");
        break;
    }

    // Receive encrypted response
    int respLen = in.readInt();
    byte[] encResp = new byte[respLen];
    in.readFully(encResp);

    // Decrypt response
    byte[] resp = decryptAES(encResp, aesKey, iv);
    iv = nextIV(iv);

    // Handle get filename
    if (command.startsWith("get ")) {
        String filename = command.substring(4);
        Files.write(Paths.get(filename), resp);
        System.out.println("File received: " + filename);
    }
    // Handle ls or error message
    else {
        System.out.println(new String(resp, "UTF-8"));
    }
}

scanner.close();

        /* ===================== RSA STEP END ===================== */
        // Do NOT close yet
    }
// AES encryption helper

    static byte[] encryptAES(byte[] plaintext, SecretKey aesKey, byte[] iv)
            throws Exception {

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                aesKey,
                new IvParameterSpec(iv)
        );

        return cipher.doFinal(plaintext);
    }

// AES decryption helper
    static byte[] decryptAES(byte[] ciphertext, SecretKey aesKey, byte[] iv)
            throws Exception {

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                Cipher.DECRYPT_MODE,
                aesKey,
                new IvParameterSpec(iv)
        );

        return cipher.doFinal(ciphertext);
    }

// IV update helper
    static byte[] nextIV(byte[] iv) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        return md5.digest(iv);
    }

}

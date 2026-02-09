
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.net.ServerSocket;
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

public class Server {

    public static void main(String[] args) throws Exception {

        int port = Integer.parseInt(args[0]);

        ServerSocket serverSocket = new ServerSocket(port);
        System.out.println("Server started on port " + port);

        Socket clientSocket = serverSocket.accept();
        DataInputStream in = new DataInputStream(clientSocket.getInputStream());

        // Read encrypted payload
        int encryptedLength = in.readInt();
        byte[] encryptedPayload = new byte[encryptedLength];
        in.readFully(encryptedPayload);

        // Read signature
        int signatureLength = in.readInt();
        byte[] signatureBytes = new byte[signatureLength];
        in.readFully(signatureBytes);

        // Load server private key
        byte[] serverPrivateKeyBytes
                = Files.readAllBytes(Paths.get("server.prv"));
        PKCS8EncodedKeySpec serverKeySpec
                = new PKCS8EncodedKeySpec(serverPrivateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        PrivateKey serverPrivateKey
                = keyFactory.generatePrivate(serverKeySpec);

        // Decrypt encrypted payload
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher.init(Cipher.DECRYPT_MODE, serverPrivateKey);

        byte[] decryptedPayload = rsaCipher.doFinal(encryptedPayload);

        // Extract client random bytes (last 16 bytes)
        byte[] clientRandomBytes = new byte[16];
        System.arraycopy(
                decryptedPayload,
                decryptedPayload.length - 16,
                clientRandomBytes,
                0,
                16
        );

        // Extract userid bytes (everything before last 16 bytes)
        int useridLength = decryptedPayload.length - 16;
        byte[] useridBytes = new byte[useridLength];
        System.arraycopy(
                decryptedPayload,
                0,
                useridBytes,
                0,
                useridLength
        );

        // Convert userid bytes to String
        String userid = new String(useridBytes, "UTF-8");
        System.out.println("Client connected: " + userid);

        // Load client public key using userid
        byte[] clientPublicKeyBytes
                = Files.readAllBytes(Paths.get(userid + ".pub"));
        X509EncodedKeySpec clientKeySpec
                = new X509EncodedKeySpec(clientPublicKeyBytes);
        PublicKey clientPublicKey
                = keyFactory.generatePublic(clientKeySpec);

        // Verify signature
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initVerify(clientPublicKey);
        sig.update(encryptedPayload);

        boolean verified = sig.verify(signatureBytes);

        if (!verified) {
            System.out.println("Signature verification failed for user: " + userid);
            clientSocket.close();
            return;
        }

        // Generate server random bytes
        SecureRandom secureRandom = new SecureRandom();
        byte[] serverRandomBytes = new byte[16];
        secureRandom.nextBytes(serverRandomBytes);

        // Combine client and server random bytes (32 bytes total)
        byte[] combinedSecret = new byte[32];
        System.arraycopy(clientRandomBytes, 0, combinedSecret, 0, 16);
        System.arraycopy(serverRandomBytes, 0, combinedSecret, 16, 16);

        // Derive AES key
        SecretKey aesKey = new javax.crypto.spec.SecretKeySpec(
                combinedSecret,
                "AES"
        );

        // STEP 6.2 — Generate initial IV using MD5
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] iv = md5.digest(combinedSecret);

        // Encrypt combined secret with client's public key
        Cipher rsaCipher2 = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher2.init(Cipher.ENCRYPT_MODE, clientPublicKey);

        byte[] encryptedCombinedSecret = rsaCipher2.doFinal(combinedSecret);

        // Sign encrypted combined secret with server private key
        Signature serverSignature = Signature.getInstance("SHA1withRSA");
        serverSignature.initSign(serverPrivateKey);
        serverSignature.update(encryptedCombinedSecret);

        byte[] serverSignatureBytes = serverSignature.sign();

        DataOutputStream out
                = new DataOutputStream(clientSocket.getOutputStream());

        out.writeInt(encryptedCombinedSecret.length);
        out.write(encryptedCombinedSecret);

        out.writeInt(serverSignatureBytes.length);
        out.write(serverSignatureBytes);

        out.flush();

        // ===== COMMAND LOOP (AFTER key agreement) =====
        while (true) {

            int cmdLen = in.readInt();
            byte[] encCmd = new byte[cmdLen];
            in.readFully(encCmd);

            byte[] cmdBytes = decryptAES(encCmd, aesKey, iv);
            String command = new String(cmdBytes, "UTF-8");
            iv = nextIV(iv);

            System.out.println("Received command: " + command);

            // bye
            if (command.equals("bye")) {
                System.out.println("Client disconnected");
                clientSocket.close();
                break;
            } // ls
            else if (command.equals("ls")) {

                File[] files = new File(".").listFiles(
                        f -> !f.getName().endsWith(".prv")
                        && !f.getName().endsWith(".pub")
                );
                

        StringBuilder result = new StringBuilder();
                for (File f : files) {
                    result.append(f.getName()).append("\n");
                }

                byte[] encResp = encryptAES(
                        result.toString().getBytes("UTF-8"),
                        aesKey,
                        iv
                );

                out.writeInt(encResp.length);
                out.write(encResp);
                out.flush();

                iv = nextIV(iv);
            } // get filename
            else if (command.startsWith("get ")) {

                String filename = command.substring(4);
                File file = new File(filename);

                if (!file.exists() || filename.endsWith(".prv")) {

                    byte[] msg = encryptAES(
                            "File not found".getBytes("UTF-8"),
                            aesKey,
                            iv
                    );

                    out.writeInt(msg.length);
                    out.write(msg);
                    out.flush();

                    iv = nextIV(iv);
                    continue;
                }

                byte[] fileBytes = Files.readAllBytes(file.toPath());
                byte[] encFile = encryptAES(fileBytes, aesKey, iv);

                out.writeInt(encFile.length);
                out.write(encFile);
                out.flush();

                iv = nextIV(iv);
            }
        }

        // Do NOT close anything yet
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

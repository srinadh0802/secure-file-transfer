import java.io.FileOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class RSAKeyGen {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.out.println("Usage: java RSAKeyGen <userid>");
            return;
        }

        String userid = args[0];

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        FileOutputStream pubOut = new FileOutputStream(userid + ".pub");
        pubOut.write(kp.getPublic().getEncoded());
        pubOut.close();

        FileOutputStream prvOut = new FileOutputStream(userid + ".prv");
        prvOut.write(kp.getPrivate().getEncoded());
        prvOut.close();

        System.out.println("Keys generated for " + userid);
    }
}

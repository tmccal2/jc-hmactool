import javacard.security.*;
import javacard.framework.*;

public class HmacUtil
{
	private static final short HMAC_BLOCK_LENGTH = (short)64;
	private MessageDigest hash;
	byte[] hmacKey;
	byte[] initIndicator;
	short keyLength;
	private static HmacUtil _instance;
	
	HmacUtil(byte alg){
		hash = MessageDigest.getInstance(alg, false);
		hmacKey = JCSystem.makeTransientByteArray(HMAC_BLOCK_LENGTH, JCSystem.CLEAR_ON_RESET);
		initIndicator = JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_RESET);
	}
	
	public static HmacUtil getInstance(byte hashAlgorithm)
	{
		if(_instance == null){
			_instance = new HmacUtil(hashAlgorithm);
		}
		return _instance;
	}
	public void setKey(byte[] inBuf, short inOffset, short length)
	{
		if(length > HMAC_BLOCK_LENGTH){
			hash.doFinal(inBuf, inOffset, length, hmacKey, (short)0);
		}else{
			Util.arrayCopy(inBuf, inOffset, hmacKey, (short)0, length);
		}
		
		processKeyBlock((byte)0x36);
	}
	public void update(byte[] inBuf, short inOffset, short inLength)
	{
		if(initIndicator[(short)0] == (byte)0)
		{
			hash.update(hmacKey, (short)0, HMAC_BLOCK_LENGTH);
		}
	}
	public short sign(byte[] inBuf, short inOffset, short inLength, byte[] outBuf, short outOffset)
	{
		if(initIndicator[(short)0] == (byte)0)
		{
			hash.update(hmacKey, (short)0, HMAC_BLOCK_LENGTH);
		}
		short send = hash.doFinal(inBuf, inOffset, inLength, outBuf, outOffset);
		processKeyBlock((byte)0x6a);
		hash.update(hmacKey, (short)0, HMAC_BLOCK_LENGTH);
		send = hash.doFinal(outBuf, outOffset, send, outBuf, outOffset);
		processKeyBlock((byte)0x6a);
		hash.reset();
		initIndicator[(short)0] = (byte)0;
		return send;
	}
	private void processKeyBlock(byte padValue)
	{
		for(short i = (short)0; i < HMAC_BLOCK_LENGTH; i++)
		{
			hmacKey[i] = (byte)(hmacKey[i] ^ padValue);
		}
	}

}

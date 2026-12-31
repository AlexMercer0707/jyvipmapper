import Foundation

/// 内置密钥材料（随 App 打包）
///
/// - `vendorPublicKey`: 「佳影游戏厅2」SpringBoardService.dylib 里写死的 RS256 公钥（原样，含 CR 换行，共 406 字节），
///   仅用于在目标文件中定位需要替换的位置。
/// - `mapperPublicKey`: 本工具自己的 2096-bit RSA 公钥（SPKI DER 的 base64，406 字节布局与上面完全一致），
///   通过同长度原地覆盖写进 SpringBoardService.dylib，使 SpringBoardService 用本工具的公钥验签。
/// - `privateKeyPKCS1Base64`: 与 `mapperPublicKey` 配对的私钥（PKCS#1 DER 的 base64），
///   运行时交给 Security.framework 以 RS256 签发 JWT。
enum KeyMaterial {

    static let vendorPublicKey: String =
        "MIIBKDANBgkqhkiG9w0BAQEFAAOCARUAMIIBEAKCAQcA38qoWJBtBWY15cxz" +
        "akoc\rpMhCZNu651wVm7gpDUQHpxR7CRylci6QCaYWzzlvxQ6fZNg/KQ0C9g" +
        "oEtfqPPCs6\r/HC2wfDYqvXlypp2GlZGfRT7ie4D94Ku7bHGmsJh0xaKT8Vb" +
        "MtWSam25Y9BanoRp\rcoirnYcXKWPsxOB1Lr7jM0vJsmv0B6avplzyfCIX52" +
        "A8DKcpCeBFA+lQTEGynb/S\rwnRRgeE6wSK/v1iJ69i9Cj9UTPOkVqkGn8EQ" +
        "hdhrh2c76AbweNUzocK+d0q51Sl6\rSBC9N4IEXIcmf/Yo64vpjGh9AezQRJ" +
        "gH7iG3v8FFxP1Tgj+PxvIBcb1T9jghR/nl\roUOWR/c5TQIDAQAB"

    static let mapperPublicKey: String =
        "MIIBKDANBgkqhkiG9w0BAQEFAAOCARUAMIIBEAKCAQcAm3FFj+hBCsj1IqvI" +
        "z0ry\r8lJgffagIeUTWsA99nIpdSbntm9Z+FJkus5ENlz9OdCcW7MMuOMXJf" +
        "k8Xw0s8LP2\rQeHe/DzUzdW4JfkC/K3FbbOG+8SzsH3gbq3U/mR2sbrEm/s7" +
        "MbraEaznc+wL2EhR\ri1roUUGhFlQ2u0h3tyMwGfDQn4kE841k+PUEDjyavi" +
        "0sp3Sb31vLo9W5iRTRw9cG\r2yjgQl6PLgTaQtr9DQO64Z2BJHHr2V3aOnzd" +
        "BGDXDEJ+LpOsX0EZe0mkdLyxUzh2\roMzBP2VShtVbhTD+HlF4d+n+QadXMh" +
        "CCTFAJcRIsViPfx7OyZR33wtA4inHRtckY\rCHWyfI0WEQIDAQAB"

    static let privateKeyPKCS1Base64: String =
        "MIIEvwIBAAKCAQcAm3FFj+hBCsj1IqvIz0ry8lJgffagIeUTWsA99nIpdSbn" +
        "tm9Z+FJkus5ENlz9OdCcW7MMuOMXJfk8Xw0s8LP2QeHe/DzUzdW4JfkC/K3F" +
        "bbOG+8SzsH3gbq3U/mR2sbrEm/s7MbraEaznc+wL2EhRi1roUUGhFlQ2u0h3" +
        "tyMwGfDQn4kE841k+PUEDjyavi0sp3Sb31vLo9W5iRTRw9cG2yjgQl6PLgTa" +
        "Qtr9DQO64Z2BJHHr2V3aOnzdBGDXDEJ+LpOsX0EZe0mkdLyxUzh2oMzBP2VS" +
        "htVbhTD+HlF4d+n+QadXMhCCTFAJcRIsViPfx7OyZR33wtA4inHRtckYCHWy" +
        "fI0WEQIDAQABAoIBBiNCTZrfvjc1z8MKT93TfKnCTVBtS7P8jAgbEMMQ8L35" +
        "8ff0KKaW+/HSvW7OZ4NAgmMbiXB71IGg2BSgfrfnvl2B4Gx7WPMKvj9gzVBn" +
        "E2A3p4/+9Zp8Zxb799Mvkyvr91KBaZM1dOcq/wJQwfwQpWyUlZtu5V0VA6g2" +
        "Py+LvAq6UPxKw+5+rJ/VqbTfeLz29TW/aaYUBq2CQCLqIfeau3XyVM1kSyQk" +
        "n2QLH9dMINbBSXiH/r7M7EuCQilNBr8MSuvG3KluYbQT+i+TI7SON3PoYatQ" +
        "VrKVDMiAcMlYn8BUt4tFOWkk0vGLx+A7BMQ3a2OntrME5ldWEe6ujbWRTc1b" +
        "NiyPlaUCgYQA00zK/1TvC6qE3SFG6hKMtP8jIHHlvyDyc0sNjF22/aMQ6wwn" +
        "V20dkVCDq/lEeVas0vgggn/P+iuUqrv8BwOiSq4ojRKATEoRznaqJv8iSiWb" +
        "WUQubWPt9s3uBry+NxUy7wHQ8OAy+ctgt+/HrpCiVivYi8bNwQhGz11CmN2w" +
        "Sx7CLA0CgYQAvFNymR9DZoL2OFi5J+PkJ2BiVHze4TSimNrWuo+rBQEJymgW" +
        "Tf6Op8yry/SGZ0QduB/ApBd3+gMZ/AQ+qj5Q0xk7zA/3lzGhzTuxilSrlmrt" +
        "zAo4Nh/3Zx3xEhijLR3dNI750WrCANMB2IARTBUjA5n8WiKjLN1qu3aCx4AQ" +
        "wdOqHRUCgYNJaq5Bx04DnKzrdGuCWw2eueOHm2t7XERBgPtlIQ661BTFxoRI" +
        "4TXbzsDhWQvMqSwFZYdOMICf6NKP/B8WhNG35wlZ8uq3FylWtm5qfE16u9Rd" +
        "UM5c3dLJ5UVl++CPnQMEfnoNp6iumFazslGMOt7c2AE2l83X2ztXQ40nNifS" +
        "Ag7vZQKBhACz880aUcxWxSc/elAatOFLWwc6kkNq0J/aDaqHhEa3tmFDnqhJ" +
        "iMeJwcIbVqGjRWxch0LNyXskVBhdPzUd+gPDY2ZHPK6qM4vXj4W7l+KKDc0C" +
        "XnWOCoeeafb0AsTRlKrN0R0XpbqRjQ9DcESW/c+CXn7LJjPj6ANX9AtNVKsu" +
        "evIfbQKBhAC9n4SkutLR3ebLeMpUpGnkwhojtkPIy3JRhm2EQ7DplBwXuMUh" +
        "B7ZH8RbCBN8BjQvvBKMsVgIRTAtcqH+Qt3PpB4K9eXAxSxODaTpZk68c6IJD" +
        "Rcnf1pWZKyF0etLyxXwXlF6tcwLGCrQEABBakFw+GLjU/iJQ0hIZiR9NNuKU" +
        "thyQyQ=="

    /// 判断字符串长度与预期是否一致（防止编辑器/格式化工具改动换行）。
    static var sanityCheck: Bool {
        vendorPublicKey.utf8.count == 406 && mapperPublicKey.utf8.count == 406
    }
}

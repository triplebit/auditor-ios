/// A device and OS recognised by its verified boot key.
struct DeviceModel {
    let name: String
    let os: String
    /// Lowest attestation and KeyMint version this device's StrongBox launched with. Upstream has a
    /// column for each, `attestationVersion` and `keymasterVersion`, but they are equal in every row.
    let minimumVersion: Int

    var hasPogoPins: Bool { name == "Google Pixel Tablet" }

    /// For looking up a key that was already verified together with its boot state.
    static func withBootKey(_ key: String) -> DeviceModel? { grapheneOS[key] ?? stock[key] }

    // Upstream has two tables for each OS. These are the StrongBox ones. The others are for keys that
    // are not in StrongBox, which this app does not accept, and have different versions for some devices.

    /// GrapheneOS boots in the "self signed" state, using its own verified boot key.
    ///
    /// Upstream: `fingerprintsStrongBoxNonStock`.
    static let grapheneOS: [String: DeviceModel] = [
        "F0A890375D1405E62EBFD87E8D3F475F948EF031BBF9DDD516D5F600A23677E8": DeviceModel(name: "Google Pixel 6", os: "GrapheneOS", minimumVersion: 100),
        "439B76524D94C40652CE1BF0D8243773C634D2F99BA3160D8D02AA5E29FF925C": DeviceModel(name: "Google Pixel 6 Pro", os: "GrapheneOS", minimumVersion: 100),
        "08C860350A9600692D10C8512F7B8E80707757468E8FBFEEA2A870C0A83D6031": DeviceModel(name: "Google Pixel 6a", os: "GrapheneOS", minimumVersion: 100),
        "3EFE5392BE3AC38AFB894D13DE639E521675E62571A8A9B3EF9FC8C44FD17FA1": DeviceModel(name: "Google Pixel 7", os: "GrapheneOS", minimumVersion: 100),
        "BC1C0DD95664604382BB888412026422742EB333071EA0B2D19036217D49182F": DeviceModel(name: "Google Pixel 7 Pro", os: "GrapheneOS", minimumVersion: 100),
        "508D75DEA10C5CBC3E7632260FC0B59F6055A8A49DD84E693B6D8899EDBB01E4": DeviceModel(name: "Google Pixel 7a", os: "GrapheneOS", minimumVersion: 100),
        "94DF136E6C6AA08DC26580AF46F36419B5F9BAF46039DB076F5295B91AAFF230": DeviceModel(name: "Google Pixel Tablet", os: "GrapheneOS", minimumVersion: 100),
        "EE0C9DFEF6F55A878538B0DBF7E78E3BC3F1A13C8C44839B095FE26DD5FE2842": DeviceModel(name: "Google Pixel Fold", os: "GrapheneOS", minimumVersion: 100),
        "CD7479653AA88208F9F03034810EF9B7B0AF8A9D41E2000E458AC403A2ACB233": DeviceModel(name: "Google Pixel 8", os: "GrapheneOS", minimumVersion: 300),
        "896DB2D09D84E1D6BB747002B8A114950B946E5825772A9D48BA7EB01D118C1C": DeviceModel(name: "Google Pixel 8 Pro", os: "GrapheneOS", minimumVersion: 300),
        "096B8BD6D44527A24AC1564B308839F67E78202185CBFF9CFDCB10E63250BC5E": DeviceModel(name: "Google Pixel 8a", os: "GrapheneOS", minimumVersion: 300),
        "9E6A8F3E0D761A780179F93ACD5721BA1AB7C8C537C7761073C0A754B0E932DE": DeviceModel(name: "Google Pixel 9", os: "GrapheneOS", minimumVersion: 300),
        "F729CAB861DA1B83FDFAB402FC9480758F2AE78EE0B61C1F2137DD1AB7076E86": DeviceModel(name: "Google Pixel 9 Pro", os: "GrapheneOS", minimumVersion: 300),
        "55D3C2323DB91BB91F20D38D015E85112D038F6B6B5738FE352C1A80DBA57023": DeviceModel(name: "Google Pixel 9 Pro XL", os: "GrapheneOS", minimumVersion: 300),
        "AF4D2C6E62BE0FEC54F0271B9776FF061DD8392D9F51CF6AB1551D346679E24C": DeviceModel(name: "Google Pixel 9 Pro Fold", os: "GrapheneOS", minimumVersion: 300),
        "0508DE44EE00BFB49ECE32C418AF1896391ABDE0F05B64F41BC9A2DFB589445B": DeviceModel(name: "Google Pixel 9a", os: "GrapheneOS", minimumVersion: 300),
        "3F7415EA26F5DF5B14EA6D153256071A7A1AF9CE7B0970B7311CC463C7EA02C7": DeviceModel(name: "Google Pixel 10", os: "GrapheneOS", minimumVersion: 300),
        "4E8EE8F717754052198CA6D2D3AAA232E2461B4293C0D6F297E519CC778DE093": DeviceModel(name: "Google Pixel 10 Pro", os: "GrapheneOS", minimumVersion: 300),
        "141D7FC32AF7958A416F2661B37CF6F27BFB376FB5CE616AEAA27A82C7A04F74": DeviceModel(name: "Google Pixel 10 Pro XL", os: "GrapheneOS", minimumVersion: 300),
        "55A2D44103E56D5EC65496399C417987BA77730E6488FC60BA058D09FC3CAEE3": DeviceModel(name: "Google Pixel 10 Pro Fold", os: "GrapheneOS", minimumVersion: 300),
        "D8F879D10419EDDC9FCDA6280718BE763F6BF12299E1F72DF3EA8AD8A8EB7F80": DeviceModel(name: "Google Pixel 10a", os: "GrapheneOS", minimumVersion: 300),
        "3D107A0D540A4BC50C2F20835138D00B7E9738AD29B09C95D9A26F18E8A8AEB1": DeviceModel(name: "Google Pixel 11", os: "GrapheneOS", minimumVersion: 400),
        "56593D128A1B547B22F325AC8C032CFC14DEFAAF60D27D5FCF002496A8E80D14": DeviceModel(name: "Google Pixel 11 Pro", os: "GrapheneOS", minimumVersion: 400),
        "304C28314919ED32BF0AACCBE20B1C4AB88F5A46B3585EE09825946C8E74EF24": DeviceModel(name: "Google Pixel 11 Pro XL", os: "GrapheneOS", minimumVersion: 400),
        "A9C30AAD5ED07DBC8B0B0D2ACBA0285C511BDC86830AB78D49334FCFD15AD43A": DeviceModel(name: "Google Pixel 11 Pro Fold", os: "GrapheneOS", minimumVersion: 400),
    ]

    /// Stock Pixel OS boots in the "verified" state.
    ///
    /// Upstream: `fingerprintsStrongBoxStock`.
    static let stock: [String: DeviceModel] = [
        "0F6E75C80183B5DEC074B0054D4271E99389EBE4B136B0819DE1F150BA0FF9D7": DeviceModel(name: "Google Pixel 6", os: "Stock", minimumVersion: 100),
        "42ED1BCA352FABD428F34E8FCEE62776F4CB2C66E06F82E5A59FF4495267BFC2": DeviceModel(name: "Google Pixel 6 Pro", os: "Stock", minimumVersion: 100),
        "9AC4174153D45E4545B0F49E22FE63273999B6AC1CB6949C3A9F03EC8807EEE9": DeviceModel(name: "Google Pixel 6a", os: "Stock", minimumVersion: 100),
        "8B2C4CD539F5075E8E7CF212ADB3DB0413FBD77D321199C73D5A473C51F2E10D": DeviceModel(name: "Google Pixel 7", os: "Stock", minimumVersion: 100),
        "26AC4C60BEB1E378357CAD0C3061347AF8DF6FBABBB0D8CEA2445855EE01E368": DeviceModel(name: "Google Pixel 7 Pro", os: "Stock", minimumVersion: 100),
        "003F1ADE9D476E612B00F2983E6AD7DCD15E6A80CC2DBB008DA7D6839ED73A8F": DeviceModel(name: "Google Pixel 7a", os: "Stock", minimumVersion: 100),
        "C72E569827EC2E19A1073D927E3B6A1C6C8322DA795D5CE44BF3B95031B37C0A": DeviceModel(name: "Google Pixel Tablet", os: "Stock", minimumVersion: 100),
        "3BBD4712D8714812E762D3FB6D2D5724800C3342B1835CDBC1D3634AE59D646E": DeviceModel(name: "Google Pixel Fold", os: "Stock", minimumVersion: 100),
        "64DEF0828FF5D3EAC65C3F5CEF46C1D855FE0A5D8525E90FB94FC3DBA9988C87": DeviceModel(name: "Google Pixel 8", os: "Stock", minimumVersion: 300),
        "E5362DDF4676E8AA134DB520749BCB1F44FE6556F5E7BFAB130CB6343476FC15": DeviceModel(name: "Google Pixel 8 Pro", os: "Stock", minimumVersion: 300),
        "9DE25FB02BB5530D44149D148437C82E267E557322530AA6F03B0AC2E92931DA": DeviceModel(name: "Google Pixel 8a", os: "Stock", minimumVersion: 300),
        "ACB5A4DD184E2C44CFA6A53D2D5C5E8674C9498A59F8AE8019942AC1FCEB1E6C": DeviceModel(name: "Google Pixel 9", os: "Stock", minimumVersion: 300),
        "06035F636BDB7F299A94B51C7D5645A913551327FFC5452B00C5830476D3208E": DeviceModel(name: "Google Pixel 9 Pro", os: "Stock", minimumVersion: 300),
        "D05975CFD778082E3D1623C91419F6D8634E579A786592118CCEA057537579B7": DeviceModel(name: "Google Pixel 9 Pro XL", os: "Stock", minimumVersion: 300),
        "800E9093D29614F5BC3FC76A0E819BA0A5C0C94A7D6A17C53E7D017D346B7172": DeviceModel(name: "Google Pixel 9 Pro Fold", os: "Stock", minimumVersion: 300),
        "3327AF62D84AB897AF2523A16DCB5801E60C5D5B97F41CA1BD099C4784F7B743": DeviceModel(name: "Google Pixel 9a", os: "Stock", minimumVersion: 300),
        "757C626A2A91FE852536546048D7CA3F50DF6C745C026DB9FF89CC4703C59481": DeviceModel(name: "Google Pixel 10", os: "Stock", minimumVersion: 300),
        "244BAAF78D0FEE555A562FDD3F70EF61036492FBA7AD192B83BB8D427E380B17": DeviceModel(name: "Google Pixel 10 Pro", os: "Stock", minimumVersion: 300),
        "CA5C81DA02B8DEBB054FC625135A7833698A9B32148E8A2EF619EBC62AB2E3D8": DeviceModel(name: "Google Pixel 10 Pro XL", os: "Stock", minimumVersion: 300),
        "072D8E3269350849F3DE787AC7A319F264C34FA326A7E70917FD96AAEFD2FB0E": DeviceModel(name: "Google Pixel 10 Pro Fold", os: "Stock", minimumVersion: 300),
        "E354CD6BBB15D64B2E95B2F79E9DF6CE22B8A5D0D66CFB70330D6A1BCD7212A0": DeviceModel(name: "Google Pixel 10a", os: "Stock", minimumVersion: 300),
        "6BDF2D55D85648098947994EC7FE6521381368EC6181CBBF6BE5515CF4AD8817": DeviceModel(name: "Google Pixel 11", os: "Stock", minimumVersion: 400),
        "E14876FD7340FF70F4BBF29C4578E8714DEDAAF07E7BD64A1193DDC6D9BB043D": DeviceModel(name: "Google Pixel 11 Pro", os: "Stock", minimumVersion: 400),
        "47DD7FE7FA25141E6D211D9741D424AE16331A77DF981E56DAF21F59E29AB625": DeviceModel(name: "Google Pixel 11 Pro XL", os: "Stock", minimumVersion: 400),
        "106857A6FB8EED09A0799C83E4AACF69544E2137D98DFF7043E87BA3DCBCFA2C": DeviceModel(name: "Google Pixel 11 Pro Fold", os: "Stock", minimumVersion: 400),
    ]
}
